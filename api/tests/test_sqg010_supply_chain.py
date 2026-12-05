"""SQG010 — a CI reference is a claim about the real world, and it is checkable.

The rule has exactly one PROVEN claim: an `owner/repo@ref` that the GitHub API
answered 404 for does not exist. Everything else is HEURISTIC hygiene (mutable tag on
a privileged workflow, missing `permissions:`, a checkout that persists credentials).
Anything the analyzer cannot verify — `${{ }}`, malformed YAML, a registry outage,
no workflow content — becomes a CoverageIssue, never a finding.

Sabotage probes (run 2026-12-03):
  (a) treat UNKNOWN as MISSING -> test_an_unverifiable_ref_is_not_a_finding RED;
  (b) drop the 40-hex check from the mutable-tag heuristic ->
      test_a_sha_pinned_ref_on_a_privileged_workflow_is_silent RED;
  (c) parse `uses:` from any YAML file -> test_a_uses_line_outside_workflows_is_ignored RED.
"""

import asyncio
from pathlib import Path
from typing import Optional

import pytest

from app.analyzers.base import (
    Confidence,
    VerificationState,
    VerificationTier,
    finalize,
)
from app.analyzers.ci_supply_chain import RULE_ID, check_ci_supply_chain
from app.coverage import plan_rule, take_census
from app.registries import Existence

SHA = "0123456789abcdef0123456789abcdef01234567"

HARDENED = f"""\
name: ci
on: [push, pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: actions/setup-python@{SHA}
"""


def _ctx(files: dict, status: Existence = Existence.EXISTS, *, verify=None) -> dict:
    issues: list = []

    async def default_verify(_owner: str, _repo: str, _ref: str,
                             _client: Optional[object] = None) -> Existence:
        return status

    return {
        "files": files,
        "added_by_file": {
            path: list(enumerate(content.splitlines(), 1))
            for path, content in files.items()
        },
        "verify_action_ref": verify if verify is not None else default_verify,
        "coverage_issues": issues,
        "_issues": issues,
    }


def _workflow(body: str) -> str:
    return f"name: ci\non: [push]\n{body}"


@pytest.mark.asyncio
async def test_a_missing_action_ref_is_proven_with_a_404_witness():
    files = {".github/workflows/ci.yml": _workflow(
        "jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: fake-org/fake-action@v1\n"
        "        with:\n          persist-credentials: false\n"
        "permissions:\n  contents: read\n"
    )}
    findings = finalize(await check_ci_supply_chain("", _ctx(files, Existence.MISSING)))
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == RULE_ID
    assert f.confidence is Confidence.CERTAIN
    assert f.tier is VerificationTier.PROVEN
    assert f.verification_state is VerificationState.VERIFIED
    assert f.witness is not None and f.witness.kind == "action_ref"
    assert f.witness.observed == "404"
    assert "fake-org/fake-action" in f.witness.authority
    assert f.block_eligible is False, "SQG010 is not a blockable category"


@pytest.mark.asyncio
async def test_an_existing_action_ref_is_silent():
    files = {".github/workflows/ci.yml": _workflow(
        "permissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: actions/checkout@v4\n"
        "        with:\n          persist-credentials: false\n"
    )}
    assert await check_ci_supply_chain("", _ctx(files, Existence.EXISTS)) == []


@pytest.mark.asyncio
async def test_an_unverifiable_ref_is_not_a_finding():
    files = {".github/workflows/ci.yml": _workflow(
        "permissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: some/action@v1\n"
        "        with:\n          persist-credentials: false\n"
    )}
    ctx = _ctx(files, Existence.UNKNOWN)
    findings = await check_ci_supply_chain("", ctx)
    assert findings == [], "an outage must never become a PROVEN 404"
    codes = {issue.code for issue in ctx["_issues"]}
    assert "sqg010_unverified_refs" in codes


@pytest.mark.asyncio
async def test_a_dynamic_ref_is_unexamined_not_a_finding():
    files = {".github/workflows/ci.yml": _workflow(
        "permissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: some/action@${{ env.REF }}\n"
        "        with:\n          persist-credentials: false\n"
    )}
    ctx = _ctx(files, Existence.MISSING)
    assert await check_ci_supply_chain("", ctx) == []
    assert "sqg010_dynamic_ref" in {i.code for i in ctx["_issues"]}


@pytest.mark.asyncio
async def test_malformed_yaml_is_unexamined_not_a_finding():
    files = {".github/workflows/broken.yml": "jobs: [unclosed\nuses: ??\n"}
    ctx = _ctx(files, Existence.MISSING)
    assert await check_ci_supply_chain("", ctx) == []
    assert "sqg010_malformed_yaml" in {i.code for i in ctx["_issues"]}


@pytest.mark.asyncio
async def test_local_and_docker_uses_are_skipped():
    files = {".github/workflows/ci.yml": _workflow(
        "permissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: ./.github/actions/local\n"
        "      - uses: docker://alpine:3.20\n"
        "      - uses: actions/checkout@v4\n"
        "        with:\n          persist-credentials: false\n"
    )}

    async def verify(owner, _repo, _ref):
        # Any line that is NOT skipped resolves to MISSING and would be a finding.
        return Existence.EXISTS if owner == "actions" else Existence.MISSING

    assert await check_ci_supply_chain("", _ctx(files, verify=verify)) == []


@pytest.mark.asyncio
async def test_a_privileged_workflow_with_a_mutable_tag_is_heuristic():
    files = {".github/workflows/ci.yml": (
        "name: ci\non: [pull_request_target]\npermissions:\n  contents: read\n"
        "jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: some/action@v1\n"
        "        with:\n          persist-credentials: false\n"
    )}
    findings = await check_ci_supply_chain("", _ctx(files, Existence.EXISTS))
    assert len(findings) == 1
    assert findings[0].confidence is Confidence.HIGH
    assert "privileged" in findings[0].message.lower()
    assert findings[0].tier is VerificationTier.HEURISTIC


@pytest.mark.asyncio
async def test_a_sha_pinned_ref_on_a_privileged_workflow_is_silent():
    files = {".github/workflows/ci.yml": (
        f"name: ci\non: [pull_request_target]\npermissions:\n  contents: read\n"
        "jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
        f"      - uses: some/action@{SHA}\n"
        "        with:\n          persist-credentials: false\n"
    )}
    assert await check_ci_supply_chain("", _ctx(files, Existence.EXISTS)) == []


@pytest.mark.asyncio
async def test_a_workflow_without_permissions_is_heuristic():
    files = {".github/workflows/ci.yml": _workflow(
        "jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: some/action@v1\n"
        "        with:\n          persist-credentials: false\n"
    )}
    findings = await check_ci_supply_chain("", _ctx(files, Existence.EXISTS))
    assert any("permissions" in f.message for f in findings)
    assert all(f.confidence is Confidence.MEDIUM for f in findings)


@pytest.mark.asyncio
async def test_checkout_without_persist_credentials_is_heuristic():
    files = {".github/workflows/ci.yml": _workflow(
        "permissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: actions/checkout@v4\n"
    )}
    findings = await check_ci_supply_chain("", _ctx(files, Existence.EXISTS))
    assert any("persist" in f.message.lower() for f in findings)


@pytest.mark.asyncio
async def test_a_hardened_workflow_has_no_findings():
    """The dogfood case: the tree after Wave 1H must be clean."""
    files = {".github/workflows/ci.yml": HARDENED}
    assert await check_ci_supply_chain("", _ctx(files, Existence.EXISTS)) == []


@pytest.mark.asyncio
async def test_a_uses_line_outside_workflows_is_ignored():
    files = {
        "docs/example.yml": "steps:\n  - uses: fake/action@v1\n",
        ".github/dependabot.yml": "updates:\n  - package-ecosystem: pip\n",
    }
    assert await check_ci_supply_chain("", _ctx(files, Existence.MISSING)) == []


@pytest.mark.asyncio
async def test_no_workflow_files_is_not_a_finding():
    ctx = _ctx({"app.py": "x = 1\n"}, Existence.MISSING)
    assert await check_ci_supply_chain("", ctx) == []
    assert ctx["_issues"] == []


def test_dogfood_the_repos_own_workflows_are_clean():
    """Wave 1H hardened these three files; the rule must see no hygiene finding."""
    root = Path(__file__).resolve().parents[2]
    files = {
        str(path.relative_to(root)).replace("\\", "/"): path.read_text(encoding="utf-8")
        for path in sorted((root / ".github" / "workflows").glob("*.yml"))
    }
    assert len(files) >= 3
    ctx = _ctx(files, Existence.EXISTS)
    findings = asyncio.run(check_ci_supply_chain("", ctx))
    assert findings == [], [(f.file_path, f.message) for f in findings]
    assert ctx["_issues"] == []


def test_coverage_is_judged_against_the_files_the_rule_reads():
    without = plan_rule("SQG010", take_census({"app.py": "x = 1\n"}))
    assert without.status == "not_applicable", (
        "a repo with no workflow must not read as a clean SQG010 pass"
    )
    with_files = plan_rule("SQG010", take_census({
        ".github/workflows/ci.yml": "on: [push]\n",
        "Dockerfile": "FROM python:3.12\n",
    }))
    assert with_files.status == "ran"
    assert with_files.covered == ["2 matching file(s)"]

"""CI supply-chain posture — the workflow files ARE the artefact, so they are guarded.

Kee Class 23 (2026-11, Tracer-Cloud/opensre): `actions/checkout` persists
GITHUB_TOKEN into `.git/config` by default, in workflows that never push; a workflow
with no `permissions:` inherits the repository's default, which is usually write;
a build job that does not need its type-check runs on untyped code; and a dependency
bot with no cooldown PRs a compromised release the hour it appears, removing the only
window in which a human could have noticed.

These checks read the YAML and assert the resolved structure — not a grep — so a key
moved to the wrong nesting level fails. YAML that does not parse fails closed.

Sabotage probes (run 2026-12-02, each re-grepped): remove one `persist-credentials`
key -> its job is named in the failure; delete `permissions:` from strix.yml -> the
permissions test RED; drop `type-check` from build.needs -> RED.
"""

from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml"))


def _load(path: Path) -> dict:
    parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(parsed, dict), f"{path.name} did not parse to a mapping"
    return parsed


def test_there_are_workflows_to_check():
    assert WORKFLOWS, "no workflow files found — the guard would pass vacuously"


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_every_checkout_disables_persisted_credentials(workflow: Path):
    document = _load(workflow)
    offenders: list[str] = []
    for job_name, job in document.get("jobs", {}).items():
        for step in job.get("steps", []):
            if str(step.get("uses", "")).startswith("actions/checkout"):
                if (step.get("with") or {}).get("persist-credentials") is not False:
                    offenders.append(job_name)
    assert not offenders, f"{workflow.name}: checkout keeps the token in git config: {offenders}"


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_every_workflow_declares_its_permissions(workflow: Path):
    document = _load(workflow)
    permissions = document.get("permissions")
    assert isinstance(permissions, dict) and permissions, (
        f"{workflow.name}: no top-level permissions block — the job inherits the"
        " repository default, which is write"
    )


def test_the_build_waits_for_the_type_check():
    document = _load(REPO_ROOT / ".github" / "workflows" / "ci.yml")
    needs = document["jobs"]["build"]["needs"]
    assert "type-check" in needs, "the image builds without the type check having passed"


def test_dependabot_has_a_cooldown_on_every_ecosystem():
    document = _load(REPO_ROOT / ".github" / "dependabot.yml")
    missing: list[str] = []
    for update in document.get("updates", []):
        cooldown = update.get("cooldown") or {}
        if int(cooldown.get("default-days", 0) or 0) < 1:
            missing.append(update.get("package-ecosystem", "?"))
    assert not missing, f"no cooldown (auto-PRs a fresh compromise): {missing}"

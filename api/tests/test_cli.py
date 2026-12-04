"""The `sqg` CLI contract: three commands, four exits, no dashboard.

The exit contract is the product surface a CI job actually consumes:

    0  CLEAN (or a scoreboard with no regressions)
    1  policy failure — FLAGGED or BLOCKED
    2  UNVERIFIED — the run could not reach a conclusion
    3  operational error — bad usage, unreadable path, git failure, bad SARIF

Argparse's default error exit is 2, which would impersonate UNVERIFIED, so the parser
is overridden to raise a usage error that main() maps to 3. That is tested below.

`pr` is exercised against a REAL temporary git repository: the whole point is that the
diff and the head-side blobs come from git, not from a mock that would agree with us.

Sabotage probes (run 2026-12-03):
  (a) map UNVERIFIED to 0 in ``_exit_code`` -> test_an_unverified_run_exits_two RED;
  (b) add PR_ADVISORY to BLOCKING_PROFILES ->
      test_the_advisory_profile_never_blocks RED;
  (c) analyze `git diff` instead of `git diff --cached` for --staged ->
      test_pr_staged_analyzes_the_index_diff RED.
"""

import json
import subprocess
from pathlib import Path

import pytest

import app.cli as cli
from app.analyzers.base import (
    Confidence,
    Evidence,
    EvidenceStrength,
    Finding,
    IntroducedState,
    Remediation,
    VerificationState,
    VerificationTier,
    Witness,
    finalize,
)
from app.calibration import CalibrationConfig, CalibrationLedger
from app.checks import apply_block_eligibility
from app.coverage import CAPABILITIES, RAN, RuleCoverage, summarize
from app.eval.scoreboard import score_case
from app.gate import PolicyProfile, Verdict
from app.scan import finding_from_dict, finding_to_dict


def _write(root: Path, files: dict) -> Path:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return root


def _all_ran() -> dict:
    return summarize([RuleCoverage(rid, cap.title, RAN) for rid, cap in CAPABILITIES.items()])


def _proven_secret() -> Finding:
    return apply_block_eligibility(finalize([Finding(
        category="secret",
        confidence=Confidence.CERTAIN,
        block_eligible=False,
        file_path="app.py",
        line_start=2,
        line_end=2,
        message="AWS access key",
        evidence=Evidence(snippet="AKIAIOSFODNN7EXAMPLE"),
        tool="builtin",
        rule_id="SQG002",
        context_engine="token_format",
        witness=Witness(kind="token_format", authority="aws", observed="AKIA..."),
    )]))[0]


def _ledger(rule_id: str = "SQG002") -> CalibrationLedger:
    return CalibrationLedger.from_metrics(
        {"strata": [{"rule_id": rule_id, "input_class": "*", "tp": 73, "fp": 0}]}
    )


def _result(findings, external=(), coverage=None) -> dict:
    return {
        "findings": [finding_to_dict(f) for f in findings],
        "external_findings": [finding_to_dict(f) for f in external],
        "coverage": coverage if coverage is not None else _all_ran(),
        "analytics": {"unexamined_files": 0, "truncated": False},
        "unexamined_files": 0,
    }


# --- the pre-commit wrapper ---------------------------------------------------------

def test_the_hook_wrapper_reports_findings_without_failing_the_commit(monkeypatch):
    import app.hook as hook

    seen = []

    def fake_cli(argv):
        seen.append(argv)
        return 1  # FLAGGED: findings exist

    monkeypatch.setattr(hook, "cli_main", fake_cli)
    assert hook.main([]) == 0, "a TODO must not red a commit"
    assert seen[0][:2] == ["pr", "--staged"]

    for code in (0, 2):
        monkeypatch.setattr(hook, "cli_main", lambda _argv, c=code: c)
        assert hook.main([]) == 0

    monkeypatch.setattr(hook, "cli_main", lambda _argv: 3)
    assert hook.main([]) == 3, "the tool itself failing must still stop the commit"


# --- serialization round trip -------------------------------------------------------

def test_pr_runners_cover_every_capability():
    """Gate D: the analyzer list is derived from the registry, not typed twice."""
    assert {rule_id for rule_id, _ in cli._PR_RUNNERS} == set(CAPABILITIES)


def test_a_serialized_finding_round_trips_every_axis():
    finding = finalize([Finding(
        category="vulnerability",
        confidence=Confidence.HIGH,
        block_eligible=True,
        file_path="requirements.txt",
        line_start=4,
        line_end=5,
        message="known advisory",
        evidence=Evidence(snippet="requests==2.19.0", context_before=["x"]),
        tool="osv",
        tool_version="1.0",
        rule_id="SQG004",
        fix_suggestion="upgrade",
        cwe=["CWE-79"],
        remediation=Remediation(kind="patch", text="upgrade", suggested_replacement="requests==2.32.4",
                                basis="OSV"),
        tier=VerificationTier.PROVEN,
        evidence_strength=EvidenceStrength.DIRECT,
        verification_state=VerificationState.VERIFIED,
        introduced_state=IntroducedState.INTRODUCED,
        context_engine="token_format",
        witness=Witness(kind="osv", authority="https://api.osv.dev", observed="affected",
                        digest="abc"),
        counterevidence=["mirror lag"],
        limitations=["only pinned versions"],
        input_class="requirements_pin",
    )])[0]
    serialized = finding_to_dict(finding)
    assert finding_to_dict(finding_from_dict(serialized)) == serialized


# --- gate wiring --------------------------------------------------------------------

def test_the_advisory_profile_never_blocks():
    result = _result([_proven_secret()])
    verdict = cli.gate_result(
        result,
        profile=PolicyProfile.PR_ADVISORY,
        calibration=CalibrationConfig(),
        ledger=_ledger(),
    )
    assert verdict is Verdict.FLAGGED


def test_the_strict_profile_blocks_only_with_a_measured_ledger():
    result = _result([_proven_secret()])
    assert cli.gate_result(
        result, profile=PolicyProfile.STRICT_CI,
        calibration=CalibrationConfig(), ledger=CalibrationLedger(),
    ) is Verdict.FLAGGED
    assert cli.gate_result(
        result, profile=PolicyProfile.STRICT_CI,
        calibration=CalibrationConfig(), ledger=_ledger(),
    ) is Verdict.BLOCKED


def test_min_lcb_above_the_measured_bound_keeps_blocking_off():
    result = _result([_proven_secret()])
    verdict = cli.gate_result(
        result, profile=PolicyProfile.STRICT_CI,
        calibration=CalibrationConfig(min_block_precision_lcb=0.999),
        ledger=_ledger(),
    )
    assert verdict is Verdict.FLAGGED


def test_rules_scope_both_reporting_and_blocking():
    result = _result([_proven_secret()])
    verdict = cli.gate_result(
        result, profile=PolicyProfile.STRICT_CI, calibration=CalibrationConfig(),
        ledger=_ledger(), rules={"SQG003"},
    )
    assert verdict is Verdict.CLEAN
    assert result["findings"] == []


# --- scan ---------------------------------------------------------------------------

def test_a_clean_project_exits_zero(tmp_path, capsys):
    repo = _write(tmp_path, {"app.py": "def add(a, b):\n    return a + b\n"})
    code = cli.main(["scan", str(repo), "--offline"])
    out = capsys.readouterr().out
    assert code == cli.EXIT_CLEAN, out
    assert "CLEAN" in out


def test_a_finding_exits_one(tmp_path, capsys):
    repo = _write(tmp_path, {"app.py": "def work():\n    # TODO: implement this\n    pass\n"})
    code = cli.main(["scan", str(repo), "--offline"])
    assert code == cli.EXIT_POLICY
    assert "SQG003" in capsys.readouterr().out


def test_json_format_is_the_contract_envelope(tmp_path, capsys):
    repo = _write(tmp_path, {"app.py": "x = 1\n"})
    code = cli.main(["scan", str(repo), "--offline", "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert code in (cli.EXIT_CLEAN, cli.EXIT_POLICY, cli.EXIT_UNVERIFIED)
    assert payload["schema"] == cli.RESULT_SCHEMA
    assert payload["command"] == "scan"
    assert payload["exit_code"] == code
    assert "coverage" in payload and "findings" in payload


def test_sarif_format_is_a_sarif_document(tmp_path, capsys):
    repo = _write(tmp_path, {"app.py": "# TODO: implement\n"})
    code = cli.main(["scan", str(repo), "--offline", "--format", "sarif"])
    document = json.loads(capsys.readouterr().out)
    assert document["version"] == "2.1.0"
    assert document["runs"][0]["results"], "the TODO must appear in SARIF too"
    assert code == cli.EXIT_POLICY


def test_markdown_format_states_scope_and_tiers(tmp_path, capsys):
    repo = _write(tmp_path, {"app.py": "# TODO: implement\n"})
    cli.main(["scan", str(repo), "--offline", "--format", "markdown"])
    out = capsys.readouterr().out
    assert "Verification scope" in out or "Verification Scope" in out
    assert "SQG003" in out


def test_output_writes_the_file_and_leaves_stdout_clean(tmp_path, capsys):
    repo = _write(tmp_path, {"app.py": "x = 1\n"})
    target = tmp_path / "result.json"
    code = cli.main(["scan", str(repo), "--offline", "--format", "json",
                     "--output", str(target)])
    assert code in (cli.EXIT_CLEAN, cli.EXIT_POLICY, cli.EXIT_UNVERIFIED)
    assert capsys.readouterr().out == ""
    assert json.loads(target.read_text(encoding="utf-8"))["schema"] == cli.RESULT_SCHEMA


def test_receipt_is_written_next_to_the_machine_output(tmp_path):
    repo = _write(tmp_path, {"app.py": "# TODO: implement\n"})
    target = tmp_path / "result.sarif"
    receipt = tmp_path / "receipt.md"
    cli.main(["scan", str(repo), "--offline", "--format", "sarif",
              "--output", str(target), "--receipt", str(receipt)])
    body = receipt.read_text(encoding="utf-8")
    assert cli.RECEIPT_MARKER in body
    assert "SQG003" in body


def test_a_missing_path_is_operational_not_unverified(tmp_path, capsys):
    code = cli.main(["scan", str(tmp_path / "nope"), "--offline"])
    assert code == cli.EXIT_OPERATIONAL
    assert "not a directory" in capsys.readouterr().err


def test_an_unknown_rule_is_operational(tmp_path, capsys):
    repo = _write(tmp_path, {"app.py": "x = 1\n"})
    code = cli.main(["scan", str(repo), "--offline", "--rules", "SQG999"])
    assert code == cli.EXIT_OPERATIONAL
    assert "SQG999" in capsys.readouterr().err


def test_an_explicit_missing_metrics_file_is_operational(tmp_path, capsys):
    repo = _write(tmp_path / "r", {"app.py": "x = 1\n"})
    code = cli.main(["scan", str(repo), "--offline",
                     "--metrics", str(tmp_path / "nope.json")])
    assert code == cli.EXIT_OPERATIONAL, "a typo must not read as 'nothing to block'"
    assert "calibration metrics not found" in capsys.readouterr().err


def test_a_missing_default_ledger_still_scans(tmp_path, monkeypatch, capsys):
    repo = _write(tmp_path / "r", {"app.py": "x = 1\n"})
    monkeypatch.setattr(cli, "_default_metrics_path", lambda: str(tmp_path / "nope.json"))
    code = cli.main(["scan", str(repo), "--offline"])
    assert code == cli.EXIT_CLEAN, "an uncalibrated checkout must still scan"
    assert "no calibration metrics" in capsys.readouterr().err


def test_an_internal_crash_exits_three_not_one(tmp_path, monkeypatch, capsys):
    repo = _write(tmp_path, {"app.py": "x = 1\n"})

    async def boom(*_args, **_kwargs):
        raise RuntimeError("analyzer returned the wrong shape")

    monkeypatch.setattr(cli, "run_scan", boom)
    code = cli.main(["scan", str(repo), "--offline"])
    assert code == cli.EXIT_OPERATIONAL, (
        "exit 1 means FLAGGED; a tool crash must never impersonate a finding"
    )
    err = capsys.readouterr().err
    assert "internal error" in err and "wrong shape" in err


def test_a_bidi_override_in_repo_text_is_stripped_from_the_report(tmp_path, capsys):
    repo = _write(tmp_path, {"app.py": "# TODO: hide \u202e text\n"})
    cli.main(["scan", str(repo), "--offline"])
    out = capsys.readouterr().out
    assert "\u202e" not in out
    assert "SQG003" in out


def test_verdict_file_records_the_verdict_and_exit(tmp_path, capsys):
    repo = _write(tmp_path, {"app.py": "# TODO: implement\n"})
    target = tmp_path / "verdict.json"
    cli.main(["scan", str(repo), "--offline", "--verdict-file", str(target)])
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["verdict"] == "FLAGGED"
    assert payload["exit_code"] == 1
    assert payload["profile"] == "pr_advisory"


def test_verdict_file_can_represent_blocked(tmp_path):
    target = tmp_path / "verdict.json"
    cli._write_verdict(str(target), {"verdict": "BLOCKED", "exit_code": 1,
                                     "profile": "strict_ci"})
    assert json.loads(target.read_text(encoding="utf-8"))["verdict"] == "BLOCKED", (
        "exit 1 alone cannot distinguish BLOCKED from FLAGGED"
    )


def test_sarif_ingest_caps_file_size(tmp_path, monkeypatch, capsys):
    repo = _write(tmp_path / "r", {"app.py": "x = 1\n"})
    sarif = tmp_path / "g.sarif"
    sarif.write_text(json.dumps({"version": "2.1.0", "runs": []}), encoding="utf-8")
    monkeypatch.setattr(cli, "_MAX_SARIF_BYTES", 1)
    code = cli.main(["scan", str(repo), "--offline", "--ingest-sarif", str(sarif)])
    assert code == cli.EXIT_OPERATIONAL
    assert "limit" in capsys.readouterr().err


def test_sarif_ingest_caps_the_result_count(tmp_path, monkeypatch, capsys):
    repo = _write(tmp_path / "r", {"app.py": "x = 1\n"})
    sarif = tmp_path / "g.sarif"
    sarif.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "gitleaks"}},
            "results": [{"ruleId": "r", "message": {"text": "m"},
                         "locations": [{"physicalLocation": {
                             "artifactLocation": {"uri": "app.py"},
                             "region": {"startLine": 1}}}]}],
        }],
    }), encoding="utf-8")
    monkeypatch.setattr(cli, "_MAX_SARIF_RESULTS", 0)
    code = cli.main(["scan", str(repo), "--offline", "--ingest-sarif", str(sarif)])
    assert code == cli.EXIT_OPERATIONAL
    assert "SARIF results" in capsys.readouterr().err


def test_a_bad_flag_exits_three_not_two(tmp_path, capsys):
    """argparse's default error code (2) would impersonate UNVERIFIED."""
    code = cli.main(["scan", str(tmp_path), "--no-such-flag"])
    assert code == cli.EXIT_OPERATIONAL
    assert capsys.readouterr().err


def test_a_nonsense_lcb_is_operational(tmp_path, capsys):
    repo = _write(tmp_path, {"app.py": "x = 1\n"})
    code = cli.main(["scan", str(repo), "--offline", "--min-lcb", "0"])
    assert code == cli.EXIT_OPERATIONAL
    assert "min_block_precision_lcb" in capsys.readouterr().err


def test_an_unreadable_sarif_ingest_is_operational(tmp_path, capsys):
    repo = _write(tmp_path, {"app.py": "x = 1\n"})
    bad = tmp_path / "not-sarif.json"
    bad.write_text("{}", encoding="utf-8")
    code = cli.main(["scan", str(repo), "--offline", "--ingest-sarif", str(bad)])
    assert code == cli.EXIT_OPERATIONAL
    assert "SARIF" in capsys.readouterr().err


def test_an_ingested_external_result_is_listed_but_cannot_block(tmp_path, capsys):
    repo = _write(tmp_path, {"app.py": "x = 1\n"})
    sarif = tmp_path / "gitleaks.sarif"
    sarif.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "gitleaks", "version": "8"}},
            "results": [{
                "ruleId": "aws-access-token",
                "level": "error",
                "message": {"text": "AWS key"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": "app.py"},
                    "region": {"startLine": 1},
                }}],
            }],
        }],
    }), encoding="utf-8")
    code = cli.main(["scan", str(repo), "--offline", "--format", "json",
                     "--ingest-sarif", str(sarif), "--profile", "strict_ci"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["external_findings"], "the imported result must be reported"
    assert payload["external_findings"][0]["tier"] == "EXTERNAL_ADVISORY"
    assert payload["external_findings"][0]["block_eligible"] is False
    assert code == cli.EXIT_POLICY, "advisory still shows up, but as FLAGGED"


# --- pr -----------------------------------------------------------------------------

def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True,
        encoding="utf-8", errors="replace",
    )
    return proc.stdout.strip()


@pytest.fixture()
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "test@example.com")
    _git(root, "config", "user.name", "Test")
    _write(root, {
        "app.py": "def value():\n    return 1\n",
        "README.md": "# demo\n",
    })
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "base")
    return root


def test_pr_scans_only_the_change(repo, monkeypatch, capsys):
    base = _git(repo, "rev-parse", "HEAD")
    _write(repo, {"app.py": "def value():\n    # TODO: implement\n    return 1\n"})
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "head")

    monkeypatch.chdir(repo)
    code = cli.main(["pr", "--base", base, "--offline", "--format", "json"])
    payload = json.loads(capsys.readouterr().out)

    assert code == cli.EXIT_POLICY
    assert payload["command"] == "pr"
    assert any(f["rule_id"] == "SQG003" and f["file_path"] == "app.py"
               for f in payload["findings"]), payload["findings"]


def test_pr_with_no_changes_is_unverified_not_clean(repo, monkeypatch, capsys):
    """Nothing was examined, so the only honest verdict is UNVERIFIED.

    `is_coverage_conclusive` refuses to call a run clean when no check had anything to
    read. A no-op PR therefore exits 2, not 0 — a green check would be a claim that
    something was verified.
    """
    base = _git(repo, "rev-parse", "HEAD")
    monkeypatch.chdir(repo)
    code = cli.main(["pr", "--base", base, "--offline"])
    assert code == cli.EXIT_UNVERIFIED
    assert "UNVERIFIED" in capsys.readouterr().out


def test_the_batch_git_reader_resolves_content_and_missing_paths(repo):
    info = cli._git_batch_check(repo, "HEAD", ["app.py", "README.md", "absent.py"])
    assert info["app.py"] is not None and info["app.py"][0] == "blob"
    assert info["README.md"] is not None and info["README.md"][0] == "blob"
    assert info["absent.py"] is None

    contents = cli._git_batch_contents(repo, "HEAD", ["app.py", "README.md"])
    assert "def value" in (contents["app.py"] or "")
    assert (contents["README.md"] or "").startswith("# demo")


def test_pr_reads_a_path_with_a_space_through_the_batch_reader(repo, monkeypatch, capsys):
    """`cat-file` output is parsed positionally; a spaced path must not shift it."""
    base = _git(repo, "rev-parse", "HEAD")
    (repo / "src").mkdir()
    (repo / "src" / "my file.py").write_text("def f():\n    # TODO: spaced\n    pass\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "space")

    monkeypatch.chdir(repo)
    code = cli.main(["pr", "--base", base, "--offline", "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert any(f["file_path"] == "src/my file.py" and f["rule_id"] == "SQG003"
               for f in payload["findings"]), payload["findings"]
    assert code == cli.EXIT_POLICY


def test_pr_supplies_the_four_arg_fetch_file_to_the_network_rules(repo, monkeypatch, capsys):
    """SQG004/SQG005 assert on repo/head/token and fetch through a four-arg callable.

    The first self-scan reported both as ERRORED because the CLI context had none of
    those keys and no explicit fetcher, so they fell back to the live GitHub client.
    """
    base = _git(repo, "rev-parse", "HEAD")
    _write(repo, {"requirements.txt": "requests==2.19.0\n"})
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "pin")

    monkeypatch.chdir(repo)
    cli.main(["pr", "--base", base, "--offline", "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    statuses = {row["rule_id"]: row["status"] for row in payload["coverage"]["rules"]}
    assert statuses["SQG004"] != "errored", statuses
    assert statuses["SQG005"] != "errored", statuses


def test_pr_staged_analyzes_the_index_diff(repo, monkeypatch, capsys):
    """A pre-commit hook must analyze what the commit WILL contain.

    The staged blob holds the TODO; the worktree has been reset to the harmless
    version. `git diff` (without ``--cached``) reports the TODO as a DELETION, so a
    run that used it would report nothing.
    """
    base = _git(repo, "rev-parse", "HEAD")
    _write(repo, {"app.py": "def value():\n    # TODO: committed\n    return 1\n"})
    _git(repo, "add", "app.py")
    _write(repo, {"app.py": "def value():\n    return 1\n"})

    monkeypatch.chdir(repo)
    code = cli.main(["pr", "--staged", "--offline", "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    locations = {(f["rule_id"], f["file_path"]) for f in payload["findings"]}
    assert ("SQG003", "app.py") in locations, (
        f"staged blob was not analyzed (base={base}): {sorted(locations)}"
    )
    assert code == cli.EXIT_POLICY


def test_pr_outside_a_git_repository_is_operational(tmp_path, monkeypatch, capsys):
    outside = tmp_path / "plain"
    outside.mkdir()
    monkeypatch.chdir(outside)
    code = cli.main(["pr", "--base", "main", "--offline"])
    assert code == cli.EXIT_OPERATIONAL
    assert "git" in capsys.readouterr().err.lower()


# --- scoreboard ---------------------------------------------------------------------

def _board(*cases):
    from app.eval.scoreboard import Scoreboard

    board = Scoreboard()
    for rule_id, expected, surprises, actual in cases:
        board.add(score_case(rule_id=rule_id, expected=expected, surprises=surprises,
                             actual=actual))
    return board


def _report(board, mismatches=()):
    """`score_corpus` returns a DecisionReport: the board plus any disagreements."""
    from app.eval.scoreboard import DecisionReport

    return DecisionReport(board=board, mismatches=list(mismatches))


def test_scoreboard_prints_the_strata(monkeypatch, capsys):
    report = _report(_board(("SQG001", {"SQG001": 1}, (), {"SQG001": 1})))

    async def fake_score_corpus():
        return report

    monkeypatch.setattr(cli, "score_corpus", fake_score_corpus)
    code = cli.main(["scoreboard"])
    out = capsys.readouterr().out
    assert code == cli.EXIT_CLEAN
    assert "SQG001" in out and "LCB95" in out


def test_scoreboard_fails_on_a_decision_mismatch_without_strict(monkeypatch, capsys):
    """A corpus/engine disagreement is not excused by a baseline.

    `--strict` compares against committed numbers; a mismatch means the engine and the
    labelled fact disagree, which no baseline can license.
    """
    from app.eval.scoreboard import DecisionMismatch

    report = _report(
        _board(("SQG001", {"SQG001": 1}, (), {"SQG001": 1})),
        mismatches=[DecisionMismatch("fx", "missing", "SQG011", "python_import_symbol", "gone")],
    )

    async def fake_score_corpus():
        return report

    monkeypatch.setattr(cli, "score_corpus", fake_score_corpus)
    code = cli.main(["scoreboard"])
    assert code == cli.EXIT_POLICY
    assert "MISMATCHES" in capsys.readouterr().out


def test_scoreboard_strict_fails_on_a_regression(monkeypatch, capsys):
    report = _report(_board(("SQG001", {"SQG001": 1}, (), {"SQG001": 2})))  # one false positive

    async def fake_score_corpus():
        return report

    monkeypatch.setattr(cli, "score_corpus", fake_score_corpus)
    monkeypatch.setattr(cli, "load_baseline", lambda _path: {
        "strata": [{"rule_id": "SQG001", "input_class": "*", "tp": 1, "fp": 0,
                    "precision": 1.0}]
    })
    code = cli.main(["scoreboard", "--strict"])
    assert code == cli.EXIT_POLICY
    assert "false positives rose" in capsys.readouterr().out


def test_scoreboard_strict_without_a_baseline_is_operational(monkeypatch, capsys):
    report = _report(_board(("SQG001", {"SQG001": 1}, (), {"SQG001": 1})))

    async def fake_score_corpus():
        return report

    monkeypatch.setattr(cli, "score_corpus", fake_score_corpus)
    monkeypatch.setattr(cli, "load_baseline", lambda _path: None)
    code = cli.main(["scoreboard", "--strict"])
    assert code == cli.EXIT_OPERATIONAL
    assert "baseline" in capsys.readouterr().err.lower()


def test_scoreboard_write_metrics_emits_a_usable_baseline(monkeypatch, tmp_path, capsys):
    report = _report(_board(("SQG001", {"SQG001": 1}, (), {"SQG001": 1})))

    async def fake_score_corpus():
        return report

    monkeypatch.setattr(cli, "score_corpus", fake_score_corpus)
    target = tmp_path / "metrics.json"
    code = cli.main(["scoreboard", "--write-metrics", str(target)])
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert code == cli.EXIT_CLEAN
    assert payload["unit"] == "decision_level_corpus"
    assert payload["strata"][0]["precision"] == 1.0, (
        "regressions() reads precision; a baseline without it silently weakens the check"
    )
    assert "73/73" in payload["note"]


# --- corpus replay ------------------------------------------------------------------

def test_corpus_replay_is_clean_when_every_decision_matches(monkeypatch, capsys):
    report = _report(_board(("SQG011", {"SQG011": 1}, (), {"SQG011": 1})))

    async def fake_score_corpus():
        return report

    monkeypatch.setattr(cli, "score_corpus", fake_score_corpus)
    code = cli.main(["corpus", "replay"])
    assert code == cli.EXIT_CLEAN
    assert "Every declared decision matched" in capsys.readouterr().out


def test_corpus_replay_fails_on_a_mismatch_and_honours_rule_filter(monkeypatch, capsys):
    from app.eval.scoreboard import DecisionMismatch

    report = _report(
        _board(("SQG011", {"SQG011": 1}, (), {"SQG011": 1})),
        mismatches=[DecisionMismatch("fx", "missing", "SQG011", "python_import_symbol", "gone")],
    )

    async def fake_score_corpus():
        return report

    monkeypatch.setattr(cli, "score_corpus", fake_score_corpus)
    assert cli.main(["corpus", "replay"]) == cli.EXIT_POLICY
    capsys.readouterr()

    # --rule narrows what is PRINTED, never what is ENFORCED. A developer iterating with
    # `--rule SQG012` must not get a clean exit while an SQG011 decision is missing: the
    # docstring promises exactly that, and the code used to contradict it (independent
    # review, 2026-12-04).
    assert cli.main(["corpus", "replay", "--rule", "SQG012"]) == cli.EXIT_POLICY
    filtered = capsys.readouterr().out
    assert "SQG011" not in filtered.split("MISMATCHES")[-1], (
        "the filter must apply to the printed report"
    )
    assert cli.main(["corpus", "replay", "--rule", "SQG999"]) == cli.EXIT_OPERATIONAL

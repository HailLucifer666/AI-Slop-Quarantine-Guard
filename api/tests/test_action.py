"""The Action and the pre-commit hook are code: parse them, don't trust them.

A YAML transform shipped an invalid workflow once (2026-12-02) because the edit was
made by string position and nobody parsed the result. These tests parse both files and
assert the properties Gate G2 promises:

  * the Action is composite and every `run` step names its shell;
  * it installs THIS action's api/ and runs `sqg pr` before doing anything else with
    the caller's project;
  * the scan step cannot fail before the SARIF upload and the receipt happen;
  * zero account: only `github.token`, never `secrets.*`;
  * the final step enforces the exit contract (1 and 3 fail, 2 warns and passes);
  * the pre-commit hook scans the index and is MANUAL in this repo, so existing
    TODOs cannot turn every commit into a failure.

Sabotage probes (run 2026-12-03):
  (a) delete `continue-on-error` from the scan step -> RED;
  (b) move the sqg install to the caller's project (`pip install .`) -> RED;
  (c) put the repo's own sqg hook back on the default stage -> RED.
"""

from pathlib import Path

import yaml

_ROOT = Path(__file__).resolve().parents[2]


def _load(name: str) -> dict:
    with (_ROOT / name).open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def _steps(action: dict) -> list:
    return action["runs"]["steps"]


def _by_name(action: dict, name: str) -> dict:
    return next(step for step in _steps(action) if step.get("name") == name)


# --- action.yml ---------------------------------------------------------------------

def test_the_action_is_composite_and_every_run_step_declares_a_shell():
    action = _load("action.yml")
    assert action["runs"]["using"] == "composite"
    for step in _steps(action):
        if "run" in step:
            assert step.get("shell"), f"run step without shell: {step.get('name')}"


def test_the_action_installs_its_own_api_not_the_callers_project():
    action = _load("action.yml")
    install = _by_name(action, "Install sqg")
    assert "$GITHUB_ACTION_PATH/api" in install["run"]
    assert "npm install" not in install["run"]


def test_the_scan_runs_sqg_pr_and_precedes_the_upload():
    action = _load("action.yml")
    names = [step.get("name") for step in _steps(action)]
    assert names.index("Scan the change") < names.index("Upload SARIF")
    scan = _by_name(action, "Scan the change")
    assert "sqg pr" in scan["run"]
    assert action["inputs"]["profile"]["default"] == "pr_advisory"


def test_the_scan_step_cannot_skip_the_sarif_upload():
    scan = _by_name(_load("action.yml"), "Scan the change")
    assert scan.get("continue-on-error") is True, (
        "a failing scan step would skip upload + receipt, which is where the detail is"
    )
    upload = _by_name(_load("action.yml"), "Upload SARIF")
    assert upload["uses"].startswith("github/codeql-action/upload-sarif@")


def test_the_action_uses_no_account_and_no_secrets():
    text = (_ROOT / "action.yml").read_text(encoding="utf-8")
    assert "secrets." not in text, "zero-account means the caller's github.token only"
    assert "GH_TOKEN: ${{ github.token }}" in text
    assert "docker login" not in text and "sqg login" not in text


def test_the_final_step_enforces_the_exit_contract():
    run = _by_name(_load("action.yml"), "Enforce the exit contract")["run"]
    assert "1) echo \"::error::sqg: policy failure" in run
    assert "exit 1" in run
    assert "2) echo \"::warning::sqg: UNVERIFIED" in run
    assert "*) echo \"::error::sqg: operational failure" in run


def test_the_action_tells_a_non_pr_caller_how_to_pass_a_base():
    run = _by_name(_load("action.yml"), "Scan the change")["run"]
    assert "no base revision" in run
    assert "fetch-depth: 0" in run


# --- pre-commit ---------------------------------------------------------------------

def test_the_published_hook_scans_the_index():
    hooks = _load(".pre-commit-hooks.yaml")
    hook = next(h for h in hooks if h["id"] == "sqg")
    assert "--staged" in hook["entry"]
    assert hook["pass_filenames"] is False, (
        "the diff drives the scan; pre-commit's file list would silently narrow it"
    )
    assert hook["language"] == "system", "the package lives in api/, not at the repo root"


def test_this_repos_own_hook_is_manual_only():
    config = _load(".pre-commit-config.yaml")
    hooks = [h for repo in config["repos"] if repo.get("repo") == "local"
             for h in repo.get("hooks", [])]
    hook = next(h for h in hooks if h["id"] == "sqg")
    assert hook.get("stages") == ["manual"], (
        "on the default stage every existing TODO would fail every commit"
    )

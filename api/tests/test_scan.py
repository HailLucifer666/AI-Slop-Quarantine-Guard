"""Whole-repo scan: offline analyzers fire over full files; analytics aggregate correctly.

Kept network-free on purpose: where a test plants an exact pin and a Python import, it
also injects the wheel-surface boundary with a synthetic wheel. Otherwise the scan would
download a real wheel, and the test would pass or fail on PyPI's availability.
"""

import asyncio
import io
import zipfile

import pytest

from app import scan as scanmod
from app.config import settings
from app.coverage import CAPABILITIES
from app.scan import aggregate, run_scan
from app.analyzers.base import Confidence, Evidence, Finding


@pytest.mark.asyncio
async def test_scan_flags_secret_and_placeholder_across_full_file():
    files = {
        "app/config.py": 'AWS_KEY = "AKIAIOSFODNN7REALKEY"\n# TODO: implement auth\nx = 1\n',
    }
    result = await run_scan(files)

    rules = {f["rule_id"] for f in result["findings"]}
    assert "SQG002" in rules  # secret (CERTAIN, full-file scan, not just a diff)
    assert "SQG003" in rules  # placeholder TODO
    assert result["analytics"]["clean"] is False
    assert result["analytics"]["files_scanned"] == 1


@pytest.mark.asyncio
async def test_kill_switch_drops_a_disabled_analyzer(monkeypatch):
    """DISABLED_ANALYZERS=SQG002 → the secret analyzer is skipped; others still run."""
    monkeypatch.setattr(settings, "disabled_analyzers", "SQG002")
    files = {"app/config.py": 'AWS_KEY = "AKIAIOSFODNN7REALKEY"\n# TODO: implement auth\n'}

    calls: list[dict] = []

    async def cb(payload: dict) -> None:
        calls.append(payload)

    result = await run_scan(files, on_progress=cb)

    rules = {f["rule_id"] for f in result["findings"]}
    assert "SQG002" not in rules  # disabled — the secret is not flagged
    assert "SQG003" in rules      # placeholder analyzer still runs
    assert calls[0]["total"] == len(CAPABILITIES)  # every rule accounted for, disabled included

    # A disabled check must be reported as switched off, never as a silent pass —
    # otherwise turning off the secret scanner would make a repo look secret-free.
    by_rule = {r["rule_id"]: r for r in result["coverage"]["rules"]}
    assert by_rule["SQG002"]["status"] == "not_run_disabled"
    assert result["coverage"]["clean"] is False
    assert result["analytics"]["clean"] is False


@pytest.mark.asyncio
async def test_slow_analyzer_times_out_without_hanging_scan(monkeypatch):
    """A single analyzer that never returns must not hang the scan — it's skipped
    after ANALYZER_BUDGET and the others still report (the hang-fix safety net).

    The budget is 3s, not 0.05s: starting worker threads and loading the Tree-sitter
    grammars on Windows can take over a second before an analyzer body even runs,
    which timed out analyzers that were working correctly. The fake analyzer sleeps
    5s, so the timeout path is still the thing under test.
    """
    monkeypatch.setattr(scanmod, "ANALYZER_BUDGET", 3.0)

    async def slow(_diff, _ctx):
        await asyncio.sleep(5)
        return []

    monkeypatch.setattr(scanmod, "check_sast", slow)  # SQG006 will hang → must be skipped

    files = {"app/config.py": 'AWS_KEY = "AKIAIOSFODNN7REALKEY"\n# TODO: x\n'}
    result = await run_scan(files)

    rules = {f["rule_id"] for f in result["findings"]}
    assert "SQG002" in rules       # other analyzers still ran to completion
    assert "SQG006" not in rules   # the hung analyzer was skipped, scan still finished
    assert result["analytics"]["files_scanned"] == 1


@pytest.mark.asyncio
async def test_readme_only_repo_is_clean_only_for_applicable_checks():
    """A readme-only repo has nothing for the code checks to read.

    They are ``not_applicable``, not failures: the three checks that can read text ran,
    and the headline says "all applicable checks ran" rather than "all 8 checks ran".
    A rule that could not run despite being applicable (disabled, partial, errored)
    still disqualifies clean — see the disabled-check test above.
    """
    files = {"README.md": "# My Project\n\nThis is a normal readme.\n"}
    result = await run_scan(files)

    assert result["findings"] == []
    assert result["analytics"]["total_findings"] == 0
    assert result["analytics"]["clean"] is True
    assert result["analytics"]["fully_covered"] is True

    statuses = {r["rule_id"]: r["status"] for r in result["coverage"]["rules"]}
    # Language-independent checks genuinely ran over the file.
    assert statuses["SQG002"] == "ran"
    assert statuses["SQG003"] == "ran"
    # These had nothing they can read, and say so instead of implying a pass.
    assert statuses["SQG001"] == "not_applicable"
    assert statuses["SQG006"] == "not_applicable"
    assert statuses["SQG009"] == "not_applicable"  # no Python to build a tree from
    assert result["coverage"]["rules_applicable"] == 2
    assert result["coverage"]["rules_not_applicable"] == len(CAPABILITIES) - 2
    assert result["coverage"]["rules_incomplete"] == 0


@pytest.mark.asyncio
async def test_fully_covered_scan_reports_clean():
    """When every check has something to read and finds nothing, clean is earned."""
    # Exactly pinned, so the installed version is knowable without a lockfile.
    files = {
        "requirements.txt": "requests==2.32.3\n",
        "app/main.py": "import requests\n\n\ndef go():\n    return requests.get('https://x')\n",
    }

    async def no_missing_packages(_ecosystem, _name, _client=None):
        from app.registries import Existence
        return Existence.EXISTS

    async def no_vulns(pins, _client=None):
        return {p: [] for p in pins}

    async def permissive_license(_ecosystem, _name, _client=None):
        return "MIT"

    async def pinned_surface(_name: str, _version: str):
        from app.sdk_index import surface_from_wheel_bytes

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(
                "requests/__init__.pyi", "def get(url: str, **kwargs): ...\n"
            )
        return surface_from_wheel_bytes(buffer.getvalue(), "requests", "2.32.3")

    result = await run_scan(
        files,
        overrides={
            "check_exists": no_missing_packages,
            "query_batch": no_vulns,
            "fetch_license": permissive_license,
            # SQG011 needs the wheel the pin resolves to. Injecting it keeps the suite
            # hermetic; without it this test would download from PyPI.
            "fetch_sdk_surface": pinned_surface,
        },
    )

    assert result["findings"] == []
    assert result["coverage"]["rules_incomplete"] == 0
    assert result["analytics"]["fully_covered"] is True
    assert result["analytics"]["clean"] is True


@pytest.mark.asyncio
async def test_range_specs_without_a_lockfile_are_reported_as_partial():
    """npm's default `^1.2.3` cannot be resolved to an installed version without a
    lockfile, so the vulnerability check must not present itself as complete."""
    files = {"package.json": '{"dependencies": {"lodash": "^4.17.21"}}\n'}

    async def unknown(_ecosystem, _name, _client=None):
        from app.registries import Existence
        return Existence.EXISTS

    async def no_vulns(pins, _client=None):
        return {p: [] for p in pins}

    result = await run_scan(files, overrides={"check_exists": unknown, "query_batch": no_vulns})

    sqg004 = next(r for r in result["coverage"]["rules"] if r["rule_id"] == "SQG004")
    assert sqg004["status"] == "partial"
    assert any("no lockfile" in nc for nc in sqg004["not_covered"])
    assert result["analytics"]["clean"] is False


@pytest.mark.asyncio
async def test_a_lockfile_resolves_the_ranges_and_restores_full_coverage():
    files = {
        "package.json": '{"dependencies": {"lodash": "^4.17.21"}}\n',
        "package-lock.json": '{"lockfileVersion": 3, "packages": {}}\n',
    }

    async def exists(_ecosystem, _name, _client=None):
        from app.registries import Existence
        return Existence.EXISTS

    async def no_vulns(pins, _client=None):
        return {p: [] for p in pins}

    async def mit(_ecosystem, _name, _client=None):
        return "MIT"

    result = await run_scan(
        files,
        overrides={"check_exists": exists, "query_batch": no_vulns, "fetch_license": mit},
    )

    sqg004 = next(r for r in result["coverage"]["rules"] if r["rule_id"] == "SQG004")
    assert sqg004["status"] == "ran"


@pytest.mark.asyncio
async def test_scan_reports_skipped_files():
    result = await run_scan({"a.py": "x = 1\n"}, skipped=["big.bin (too large)"])
    assert result["analytics"]["files_skipped"] == 1
    assert result["skipped"] == ["big.bin (too large)"]


@pytest.mark.asyncio
async def test_run_scan_emits_honest_phase_progress():
    """on_progress fires once per analyzer COMPLETION plus a final 'reporting'.

    The index is the completed count (1..8), not the analyzer's dispatch slot: the
    scan #42 contract pinned `[0..7]` here, which every gather-dispatched analyzer
    satisfied within milliseconds of starting — a progress metric that could not
    distinguish "started" from "finished" (kee class 14, false green). The phase of
    each callback is whichever rule finished, so the set is asserted rather than
    the order.
    """
    calls: list[dict] = []

    async def cb(payload: dict) -> None:
        calls.append(payload)

    await run_scan({"a.py": "x = 1\n"}, on_progress=cb)

    total = len(CAPABILITIES)
    assert len(calls) == total + 1  # every analyzer + reporting
    assert [c["index"] for c in calls] == list(range(1, total + 1)) + [total]
    assert [c["completed"] for c in calls[:-1]] == list(range(1, total + 1))
    assert all(c["total"] == total for c in calls)
    assert calls[-1]["phase"] == "reporting"
    # Every analyzer reports exactly once, whatever order they finish in.
    assert sorted(c["phase"] for c in calls[:-1]) == sorted(
        ["dependencies", "placeholders", "secrets", "vulnerabilities",
         "sast", "licenses", "typosquat", "simplify", "supply_chain",
         "sdk_hallucinations", "local_imports", "test_quality", "error_paths"]
    )
    assert all(c["files_total"] == 1 for c in calls)
    # findings_so_far is monotonic non-decreasing
    counts = [c["findings_so_far"] for c in calls]
    assert counts == sorted(counts)


def _f(rule_id, confidence=Confidence.HIGH, block=False, path="a.py"):
    return Finding(
        category="x", confidence=confidence, block_eligible=block, file_path=path,
        line_start=1, line_end=1, message="m", evidence=Evidence(snippet="s"),
        tool="t", rule_id=rule_id,
    )


def test_aggregate_counts_by_rule_confidence_and_file():
    findings = [
        _f("SQG002", Confidence.CERTAIN, block=True, path="a.py"),
        _f("SQG003", Confidence.MEDIUM, path="a.py"),
        _f("SQG003", Confidence.MEDIUM, path="b.py"),
    ]
    a = aggregate(findings, files_scanned=5, skipped=[])
    assert a["total_findings"] == 3
    assert a["by_rule"] == {"SQG002": 1, "SQG003": 2}
    assert a["by_confidence"]["CERTAIN"] == 1
    assert a["by_confidence"]["MEDIUM"] == 2
    assert a["block_eligible"] == 1
    assert a["top_files"][0] == {"file_path": "a.py", "count": 2}
    assert a["clean"] is False


# --- a scanned repo must not be able to edit its own report -----------------------


@pytest.mark.asyncio
async def test_secret_behind_a_repo_gitignore_is_still_reported(tmp_path):
    """The F1 end-to-end proof, and the tightest statement of the product promise.

    Before the fix, adding one line to the scanned repository's own .gitignore took a
    committed, format-valid AWS access key id from SQG002=1 to SQG002=0 — with
    files_skipped still reporting 0, so nothing told the user anything had been withheld.
    """
    from app.ingest import walk_dir

    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "credentials.py").write_text(
        'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7REALKEY"\n', encoding="utf-8"
    )
    (tmp_path / ".gitignore").write_text("credentials.py\n", encoding="utf-8")

    ingested = walk_dir(str(tmp_path))
    result = await run_scan(
        ingested.files, ingested.skipped, suppressed=ingested.suppressed,
    )

    assert result["analytics"]["by_rule"].get("SQG002") == 1


@pytest.mark.asyncio
async def test_unexamined_files_disqualify_a_clean_verdict():
    """The class fix, not just the F1 instance.

    A file we did not read is a gap whatever the reason — the repo's ignore rules, or
    our own size/count caps. `clean` previously derived from rule statuses alone, so a
    cap-skipped file sat happily beside "All clear".
    """
    files = {"app/util.py": "def add(a, b):\n    return a + b\n"}

    baseline = await run_scan(files)
    with_skip = await run_scan(files, ["huge.bin (exceeds 1024KB file cap)"])
    with_suppression = await run_scan(files, suppressed=["build/ (repo .gitignore)"])

    # Whatever the baseline concludes, an unexamined file must remove the clean claim.
    assert with_skip["analytics"]["clean"] is False
    assert with_suppression["analytics"]["clean"] is False
    assert with_skip["analytics"]["fully_covered"] is False
    assert with_suppression["analytics"]["fully_covered"] is False
    assert with_suppression["analytics"]["files_suppressed"] == 1
    assert baseline["analytics"]["files_suppressed"] == 0


@pytest.mark.asyncio
async def test_the_true_file_count_is_used_not_the_entry_counts():
    """Scan #40: twelve suppressed DIRECTORY notes stood for 15,660 unread FILES, and
    the report said twelve. The ingest now supplies the file count and the eligible
    universe, and the scan must carry both through unchanged."""
    files = {"app/util.py": "def add(a, b):\n    return a + b\n"}
    result = await run_scan(
        files,
        suppressed=["packages/ (11627 files excluded by the repository's own ignore rules)"],
        unexamined_files=15660,
        files_total=15703,
        unexamined_by_reason={"ignored_directory": 15657, "memory_budget": 3},
        truncated=True,
        budget_bytes=1024,
    )

    assert result["coverage"]["unexamined_files"] == 15660
    assert result["analytics"]["unexamined_files"] == 15660
    assert result["analytics"]["files_total"] == 15703
    assert result["analytics"]["files_read"] == 1
    assert result["analytics"]["unexamined_by_reason"]["ignored_directory"] == 15657
    assert result["analytics"]["truncated"] is True
    assert result["analytics"]["clean"] is False


# --- the analyzer budget must actually be enforceable -----------------------------


@pytest.mark.asyncio
async def test_a_synchronous_analyzer_that_overruns_is_actually_stopped(monkeypatch):
    """ANALYZER_BUDGET was unenforceable for the three synchronous analyzers.

    check_secrets, check_sast and check_placeholders are `async def` with zero awaits.
    A coroutine with no await runs start-to-finish in one step, and asyncio.wait_for can
    only fire its timeout at a suspension point that never arrives — so the budget never
    triggered and the heartbeat task on the same loop was starved for the whole run.
    Measured worst case at the ingest ceiling was 23s, well under the 90s budget, so this
    was latent rather than live: the ingest caps were doing the protecting, not the
    timeout. This test makes the timeout do its job.
    """
    import time as _time

    def _sync_overrun():
        deadline = _time.monotonic() + 2.0
        while _time.monotonic() < deadline:
            pass
        return []

    async def slow_secrets(_diff, _ctx):
        return _sync_overrun()

    monkeypatch.setattr(scanmod, "check_secrets", slow_secrets)
    monkeypatch.setattr(scanmod, "ANALYZER_BUDGET", 0.3)

    result = await run_scan({"app/x.py": "x = 1\n"})

    secrets_row = next(r for r in result["coverage"]["rules"] if r["rule_id"] == "SQG002")
    assert secrets_row["status"] == "timed_out"
    # A stopped check is a gap, never a pass.
    assert result["analytics"]["clean"] is False


@pytest.mark.asyncio
async def test_a_sync_analyzer_runs_off_the_event_loop(monkeypatch):
    """A CPU-bound sync rule must be driven in a worker thread, not on the loop.

    ``worker._heartbeat_loop`` is an asyncio task. If a sync rule occupied the loop, a
    long analyzer could let the scan's 300s lease lapse and a healthy scan would be
    reconciled to failed. This tests the offload helper directly: a whole-scan ticker
    is also starved by GIL contention from the busy thread, which is a scheduling
    property of threads rather than the loop being blocked, so the whole-scan count is
    not a stable signal on Windows.
    """
    import time as _time

    ticks = []

    async def ticker():
        while True:
            await asyncio.sleep(0.02)
            ticks.append(1)

    def _sync_work():
        deadline = _time.monotonic() + 1.0
        while _time.monotonic() < deadline:
            pass
        return []

    async def sync_rule():
        return _sync_work()

    beat = asyncio.create_task(ticker())
    try:
        await scanmod._run_analyzer("SQG006", sync_rule, 5.0)
    finally:
        beat.cancel()

    # ~50 ticks are due across the 1s worker-thread run; a small count proves the loop
    # kept scheduling while the thread was busy.
    assert len(ticks) > 5, f"event loop was starved: only {len(ticks)} ticks"


@pytest.mark.asyncio
async def test_npm_alias_pin_reaches_osv_with_target_and_version():
    """CR-HARDENING Phase 1 (2026-11-29), end to end: an npm alias whose target
    version carries a known advisory must reach the OSV batch as
    (npm, typescript, 7.0.2) and produce a SQG004 finding. The pre-fix code
    stored the raw `npm:typescript@7.0.2` spec as the version, so the
    exact-semver filter silently dropped the pin — recorded queries stayed
    empty, which is the defect's fingerprint."""
    import json as _json

    from app.registries import Existence

    recorded_pins: list = []

    async def exists(_ecosystem, _name, _client=None):
        return Existence.EXISTS

    async def batch(pins, _client=None):
        recorded_pins.extend(pins)
        return {p: [{"id": "GHSA-0000-test-probe", "affected": [], "database_specific": {}}] for p in pins}

    async def mit(_ecosystem, _name, _client=None):
        return "MIT"

    files = {"package.json": _json.dumps({"dependencies": {"typescript-7": "npm:typescript@7.0.2"}})}
    result = await run_scan(files, overrides={"check_exists": exists, "query_batch": batch, "fetch_license": mit})

    assert ("npm", "typescript", "7.0.2") in recorded_pins, (
        f"alias pin never queried; queried={recorded_pins!r}"
    )
    assert any(f["rule_id"] == "SQG004" for f in result["findings"])


@pytest.mark.asyncio
async def test_npm_alias_range_stays_unresolved_not_invented():
    """The alias fix resolves the NAME to the target and reports the range AS
    DECLARED — a caret range is not an installed version, so SQG004 must skip
    it rather than query a guessed version (never invent pins)."""
    import json as _json

    from app.registries import Existence

    recorded_pins: list = []

    async def exists(_ecosystem, _name, _client=None):
        return Existence.EXISTS

    async def batch(pins, _client=None):
        recorded_pins.extend(pins)
        return {p: [] for p in pins}

    async def mit(_ecosystem, _name, _client=None):
        return "MIT"

    # The range embeds "1.0.0" deliberately: an implementation that INVENTED an
    # installed version (e.g. a default like 1.0.0) would anchor it on this line
    # and query OSV — which this test must catch, not wave through.
    files = {"package.json": _json.dumps({"dependencies": {"react-next": "npm:react@>=1.0.0"}})}
    result = await run_scan(files, overrides={"check_exists": exists, "query_batch": batch, "fetch_license": mit})

    # No OSV query AT ALL may leave this scan: a range is not an installed
    # version, so nothing here is checkable — not under the declared range and
    # not under any invented pin.
    assert recorded_pins == [], f"ranged alias produced OSV queries: {recorded_pins!r}"
    assert result["findings"] == []

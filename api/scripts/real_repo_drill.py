"""Real-repo drill: scan three pinned repositories end to end, online and offline.

    python scripts/real_repo_drill.py [--workdir DIR] [--out docs/REAL_REPO.md]

WHY THIS EXISTS. The synthetic corpus proves a rule makes the decisions it should on
the shapes we planted. It says nothing about a real repository: whether ingest reads the
whole tree, whether an analyzer errors out on real syntax, whether a rule that looked
fast on 40 fixture lines is fast enough on 400 files.

The assertion that gives this drill its value is the COVERAGE ROW CHECK. A scan that
exits cleanly with zero findings can be a scan where every analyzer died — the failure
mode this project has hit before, and the one a findings count cannot see. So a single
`errored` or `timed_out` coverage row fails the drill, and the failure is printed with
the analyzer name.

Run twice per repository:

* **online** — every network boundary live (registries, OSV, PyPI wheel fetch).
* **offline** — every boundary stubbed to UNKNOWN/empty via `cli_scan._offline_overrides`,
  which is the same stub set `sqg scan --offline` uses. This is the mode CI and an
  air-gapped review get, so it must not error either; it may (correctly) report fewer
  findings, and those checks must show as `partial` rather than `ran`+silent.

A repository that cannot be cloned is recorded UNAVAILABLE with the git error. It is
never rendered as a pass, and it never contributes to a rate.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# Pinned by name, cloned at their default branch and recorded at the exact commit that
# was scanned. Three ecosystems of the same shape: an async HTTP client, a sync web
# framework, and a typed ORM layer — all Python, all with real test suites.
REPOS: Tuple[str, ...] = ("encode/httpx", "pallets/flask", "tiangolo/sqlmodel")

# A scan that dies partway through is not a result. These two statuses are the ones
# `app.coverage` uses when a check could not finish.
DEAD_STATUSES = frozenset({"errored", "timed_out"})


@dataclass
class ScanRun:
    mode: str
    duration_ms: int = 0
    files_read: int = 0
    files_total: int = 0
    findings: int = 0
    by_rule: Dict[str, int] = field(default_factory=dict)
    rules_ran: int = 0
    rules_applicable: int = 0
    dead: List[str] = field(default_factory=list)
    partial: List[str] = field(default_factory=list)
    error: str = ""


@dataclass
class RepoRun:
    repo: str
    commit: str = ""
    available: bool = True
    detail: str = ""
    online: Optional[ScanRun] = None
    offline: Optional[ScanRun] = None


def _clone(repo: str, workdir: Path) -> Tuple[Optional[Path], str, str]:
    """Shallow-clone into `<workdir>/<owner>__<name>`. Returns (root, commit, error)."""
    target = workdir / repo.replace("/", "__")
    if target.is_dir():
        shutil.rmtree(target, ignore_errors=True)
    clone = subprocess.run(
        ["git", "clone", "--depth", "1", "--quiet", f"https://github.com/{repo}.git", str(target)],
        capture_output=True, text=True, timeout=600,
    )
    if clone.returncode != 0:
        return None, "", (clone.stderr or clone.stdout or "git clone failed").strip()[:300]
    head = subprocess.run(
        ["git", "-C", str(target), "rev-parse", "HEAD"],
        capture_output=True, text=True, timeout=60,
    )
    commit = (head.stdout or "").strip()
    if head.returncode != 0 or not commit:
        return None, "", "cloned but HEAD could not be read"
    return target, commit, ""


def _summarize(result: dict) -> Tuple[int, int, List[str], List[str], int, int]:
    """(files_read, files_total, dead rule ids, partial rule ids, rules_ran, applicable)."""
    analytics = result.get("analytics") or {}
    coverage = result.get("coverage") or {}
    rows = coverage.get("rules") or []
    dead = [row["rule_id"] for row in rows if row.get("status") in DEAD_STATUSES]
    partial = [row["rule_id"] for row in rows if row.get("status") == "partial"]
    return (
        int(analytics.get("files_read", analytics.get("files_scanned", 0))),
        int(analytics.get("files_total", analytics.get("files_scanned", 0))),
        dead,
        partial,
        int(coverage.get("rules_ran", 0)),
        int(coverage.get("rules_applicable", coverage.get("rules_total", 0))),
    )


async def _scan(root: Path, *, offline: bool) -> ScanRun:
    from app.cli_scan import _offline_overrides
    from app.ingest import walk_dir
    from app.scan import run_scan

    run = ScanRun(mode="offline" if offline else "online")
    try:
        ingested = walk_dir(str(root))
        overrides = await _offline_overrides() if offline else None
        result = await run_scan(
            ingested.files, ingested.skipped, overrides=overrides,
            suppressed=ingested.suppressed,
        )
    except Exception as exc:  # noqa: BLE001 — the drill reports the failure, never hides it
        run.error = f"{type(exc).__name__}: {exc}"
        return run

    run.duration_ms = int(result.get("duration_ms") or 0)
    run.findings = len(result.get("findings") or [])
    counts: Dict[str, int] = {}
    for finding in result.get("findings") or []:
        counts[finding["rule_id"]] = counts.get(finding["rule_id"], 0) + 1
    run.by_rule = dict(sorted(counts.items()))
    (run.files_read, run.files_total, run.dead, run.partial,
     run.rules_ran, run.rules_applicable) = _summarize(result)
    return run


def _render(runs: List[RepoRun], generated_on: str) -> str:
    lines = [
        f"# Real-repo drill — {generated_on}",
        "",
        "Produced by `api/scripts/real_repo_drill.py`: three pinned public repositories,",
        "each scanned end to end with every analyzer, once with the network live and once",
        "with every boundary stubbed (the mode CI and an air-gapped review use).",
        "",
        "**The pass condition is the coverage column, not the findings column.** A scan",
        "that reports zero findings while an analyzer errored or timed out has not told",
        "you the code is clean; it has told you it did not look. Any `dead` entry below",
        "fails the run.",
        "",
        "| Repository | Commit | Mode | Duration | Files read | Findings | Checks ran | Dead |",
        "|---|---|---|---:|---:|---:|---:|---|",
    ]
    for run in runs:
        if not run.available:
            lines.append(
                f"| `{run.repo}` | — | — | — | — | — | — | **UNAVAILABLE** — {run.detail} |"
            )
            continue
        for scan in (run.online, run.offline):
            if scan is None:
                continue
            dead = ", ".join(scan.dead) if scan.dead else ("error: " + scan.error if scan.error else "none")
            lines.append(
                f"| `{run.repo}` | `{run.commit[:12]}` | {scan.mode} | "
                f"{scan.duration_ms / 1000:.1f}s | {scan.files_read}/{scan.files_total} | "
                f"{scan.findings} | {scan.rules_ran}/{scan.rules_applicable} | {dead} |"
            )
    lines.append("")

    lines.append("## Findings by rule")
    lines.append("")
    for run in runs:
        if not run.available:
            continue
        for scan in (run.online, run.offline):
            if scan is None:
                continue
            rendered = ", ".join(f"{rule} ×{n}" for rule, n in scan.by_rule.items()) or "none"
            lines.append(f"- `{run.repo}` ({scan.mode}): {rendered}")
    lines.append("")

    dead_runs = [
        f"`{run.repo}` ({scan.mode}): {', '.join(scan.dead)}"
        for run in runs if run.available
        for scan in (run.online, run.offline)
        if scan and scan.dead
    ]
    unavailable = [run.repo for run in runs if not run.available]
    lines.append("## Verdict")
    lines.append("")
    if dead_runs or unavailable:
        if unavailable:
            lines.append(
                "**FAIL** — these repositories were not measured at all: "
                + ", ".join(f"`{name}`" for name in unavailable)
                + ". The drill's claim is about repositories it actually cloned, so an "
                "UNAVAILABLE row is not a pass and this document does not report one."
            )
            lines.append("")
        if dead_runs:
            lines.append("**FAIL** — a check did not finish on:")
            for entry in dead_runs:
                lines.append(f"- {entry}")
            lines.append("")
            lines.append(
                "Zero findings from a dead analyzer reads as a pass and is not one. This run "
                "does not support any claim about the rules that died."
            )
    else:
        lines.append(
            "**PASS** — every applicable check finished on all three repositories, in both "
            "modes. Findings counts are what the rules decided, not evidence that the "
            "repositories are clean."
        )
    lines.append("")
    return "\n".join(lines)


def _check(runs: List[RepoRun]) -> List[str]:
    problems: List[str] = []
    for run in runs:
        if not run.available:
            problems.append(f"{run.repo}: UNAVAILABLE ({run.detail})")
            continue
        if run.commit and len(run.commit) != 40:
            problems.append(f"{run.repo}: commit is not a full SHA ({run.commit!r})")
        for scan in (run.online, run.offline):
            if scan is None:
                problems.append(f"{run.repo}: {scan} run missing")
                continue
            if scan.error:
                problems.append(f"{run.repo}/{scan.mode}: scan raised {scan.error}")
            for rule_id in scan.dead:
                problems.append(f"{run.repo}/{scan.mode}: {rule_id} did not finish")
            if scan.files_read == 0:
                problems.append(f"{run.repo}/{scan.mode}: read zero files")
    return problems


async def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="real_repo_drill.py")
    parser.add_argument("--workdir", default="", help="clone location (default: temp)")
    parser.add_argument("--out", default="", help="write the Markdown report here")
    parser.add_argument("--json", default="", help="write the raw measurements here")
    parser.add_argument("--repos", default=",".join(REPOS),
                        help="comma-separated owner/name list")
    args = parser.parse_args(argv)

    from datetime import date

    generated_on = date.today().isoformat()
    workdir = Path(args.workdir) if args.workdir else Path(tempfile.mkdtemp(prefix="sqg-drill-"))
    workdir.mkdir(parents=True, exist_ok=True)
    repos = [part.strip() for part in args.repos.split(",") if part.strip()]

    print(f"workdir {workdir}")
    runs: List[RepoRun] = []
    started = time.monotonic()
    for index, repo in enumerate(repos, 1):
        print(f"[{index}/{len(repos)}] {repo} …", flush=True)
        run = RepoRun(repo=repo)
        root, commit, error = _clone(repo, workdir)
        if root is None:
            run.available = False
            run.detail = error
            print(f"    UNAVAILABLE: {error}")
            runs.append(run)
            continue
        run.commit = commit
        run.online = await _scan(root, offline=False)
        print(f"    online : {run.online.findings} findings, "
              f"{run.online.files_read}/{run.online.files_total} files, "
              f"{run.online.duration_ms / 1000:.1f}s, dead={run.online.dead or 'none'}",
              flush=True)
        run.offline = await _scan(root, offline=True)
        print(f"    offline: {run.offline.findings} findings, "
              f"{run.offline.files_read}/{run.offline.files_total} files, "
              f"{run.offline.duration_ms / 1000:.1f}s, dead={run.offline.dead or 'none'}",
              flush=True)
        runs.append(run)

    report = _render(runs, generated_on)
    if args.out:
        Path(args.out).write_text(report, encoding="utf-8")
        print(f"\nwrote {args.out}")
    if args.json:
        Path(args.json).write_text(
            json.dumps({"generated_on": generated_on, "repos": [asdict(r) for r in runs]},
                       indent=2, default=str) + "\n",
            encoding="utf-8",
        )
        print(f"wrote {args.json}")

    problems = _check(runs)
    elapsed = time.monotonic() - started
    print(f"\ndrill finished in {elapsed:.1f}s")
    if problems:
        print("FAIL")
        for problem in problems:
            print(f"- {problem}")
        return 1
    print("PASS — every applicable check finished on every repository, in both modes")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

"""`sqg` — the command-line control plane.

    sqg scan <path>              whole-tree scan
    sqg pr [--base REF] [--head REF] [--staged]
    sqg scoreboard [--strict]
    sqg corpus replay [--rule ID] [--json]

Exit contract (the part CI consumes):

    0  CLEAN — every applicable check concluded and found nothing; or a scoreboard
       with no regressions
    1  policy failure — FLAGGED or BLOCKED (a finding exists)
    2  UNVERIFIED — the run could not reach a conclusion (unread files, a rule that
       errored or timed out, a diff that could not be fetched)
    3  operational error — bad usage, unreadable path, git failure, malformed SARIF,
       unreadable calibration metrics

Two switches gate blocking, exactly as in the service: the profile must be
``strict_ci`` or ``local_audit`` AND the finding must pass
``calibration.is_block_eligible`` (PROVEN, witnessed, own engine, provable substrate,
conclusive coverage, measured Wilson-95 LCB). With no committed
``corpus/baseline_metrics.json`` the ledger is empty, so STRICT_CI still cannot block —
that is the correct starting state, not a missing feature.

No Redis, no database, no GitHub account. `--offline` stubs every entry in
``scan.NETWORK_BOUNDARIES`` through ``cli_scan._offline_overrides`` (one definition).
"""

import argparse
import asyncio
import glob
import json
import os
import re
import subprocess
import sys
import time
import traceback
from datetime import date
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from app.analyzers.ast_ctx import BoundedAstCache
from app.analyzers.base import (
    Finding,
    finalize,
)
from app.analyzers.supply_chain import check_supply_chain
from app.analyzers.sdk_hallucinations import check_sdk_hallucinations
from app.analyzers.local_imports import check_local_imports
from app.analyzers.test_quality import check_test_quality
from app.analyzers.error_paths import check_error_paths
from app.analyzers.dependencies import check_dependencies
from app.analyzers.licenses import check_licenses
from app.analyzers.placeholders import check_placeholders
from app.analyzers.sast import check_sast
from app.analyzers.secrets import check_secrets
from app.analyzers.simplify import check_simplify
from app.analyzers.typosquat import check_typosquat
from app.analyzers.vulns import check_vulnerabilities
from app.cache import cached_existence, cached_license, cached_osv_batch, cached_registry_created
from app.calibration import (
    CalibrationConfig,
    CalibrationLedger,
    load_baseline_metrics,
)
from app.checks import apply_block_eligibility, dedupe_findings
from app.cli_scan import _offline_overrides
from app.config import settings
from app.coverage import (
    CAPABILITIES,
    ERRORED,
    NOT_APPLICABLE,
    NOT_RUN_DISABLED,
    TIMED_OUT,
    RuleCoverage,
    note_analyzer_issues,
    note_missing_engines,
    plan_rule,
    summarize,
    take_census,
)
from app.diff import parse_diff
from app.engines import probe_all_cached, rules_missing_an_engine
from app.eval.corpus import CorpusUnavailable, score_corpus
from app.eval.scoreboard import DecisionReport, Scoreboard, load_baseline, regressions
from app.gate import BLOCKING_PROFILES, GateInput, PolicyProfile, Verdict, decide
from app.github_client import PR_FETCH_MAX_BYTES, PR_FETCH_MAX_FILES, _ancestor_manifest_paths
from app.grouping import group_findings, summarize_groups
from app.ingest import MAX_FILE_BYTES, IngestError, walk_dir
from app.manifests import collect_workspace_names
from app.registries import check_action_ref, verify_oci_tag
from app.sdk_index import fetch_sdk_surface
from app.sarif import SarifError, build_sarif, import_sarif, merge_external_findings
from app.scan import (
    ANALYZER_BUDGET,
    TOP_FILES,
    _run_analyzer,
    aggregate,
    finding_from_dict,
    finding_to_dict,
    run_scan,
)

RESULT_SCHEMA = "sqg.result/1"
RECEIPT_MARKER = "<!-- sqg-receipt -->"
RECEIPT_HEADING = "### AI Slop Quarantine Guard"

EXIT_CLEAN = 0
EXIT_POLICY = 1
EXIT_UNVERIFIED = 2
EXIT_OPERATIONAL = 3

_EXIT_BY_VERDICT = {
    Verdict.CLEAN: EXIT_CLEAN,
    Verdict.FLAGGED: EXIT_POLICY,
    Verdict.BLOCKED: EXIT_POLICY,
    Verdict.UNVERIFIED: EXIT_UNVERIFIED,
}

_TIER_ORDER = {"PROVEN": 0, "HEURISTIC": 1, "EXTERNAL_ADVISORY": 2}
_CONFIDENCE_ORDER = {"CERTAIN": 0, "HIGH": 1, "MEDIUM": 2}

# Mirrors app.worker's PR analyzer set by design; `test_pr_runners_cover_every_rule`
# pins this to CAPABILITIES so a new rule cannot be silently absent from `sqg pr`.
_PR_RUNNERS = [
    ("SQG001", lambda ctx, diff: check_dependencies(diff, ctx)),
    ("SQG003", lambda ctx, diff: check_placeholders(diff, ctx)),
    ("SQG002", lambda ctx, diff: check_secrets(diff, ctx)),
    ("SQG004", lambda ctx, diff: _vulns(diff, ctx)),
    ("SQG006", lambda ctx, diff: check_sast(diff, ctx)),
    ("SQG005", lambda ctx, diff: _licenses(diff, ctx)),
    ("SQG007", lambda ctx, diff: check_typosquat(diff, ctx)),
    ("SQG009", lambda ctx, diff: check_simplify(diff, ctx)),
    ("SQG010", lambda ctx, diff: check_supply_chain(diff, ctx)),
    ("SQG011", lambda ctx, diff: check_sdk_hallucinations(diff, ctx)),
    ("SQG012", lambda ctx, diff: check_local_imports(diff, ctx)),
    ("SQG013", lambda ctx, diff: check_test_quality(diff, ctx)),
    ("SQG014", lambda ctx, diff: check_error_paths(diff, ctx)),
]

# Set by _analyze_pr for the SQG004/SQG005 boundaries, so the thunks above stay
# one-line while the boundary still honours --offline. Module state is safe here: the
# CLI is a single-shot process.
_NET_BOUNDARY: Dict[str, Callable[..., Any]] = {
    "query_batch": cached_osv_batch,
    "fetch_license": cached_license,
}
_FETCH_BOUNDARY: Dict[str, Optional[Callable[..., Any]]] = {"fetch_file": None}


async def _vulns(diff: str, ctx: dict) -> List[Finding]:
    return await check_vulnerabilities(
        diff, ctx,
        fetch_file=_FETCH_BOUNDARY["fetch_file"],
        query_batch=_NET_BOUNDARY["query_batch"],
    )


async def _licenses(diff: str, ctx: dict) -> List[Finding]:
    return await check_licenses(
        diff, ctx,
        fetch_file=_FETCH_BOUNDARY["fetch_file"],
        fetch_license=_NET_BOUNDARY["fetch_license"],
    )


# Control (C0/C1) and bidi-override characters are stripped from every rendered
# report. JSON/SARIF escape them, so stripping the text is safe there; the human
# report and the PR receipt would otherwise render repository-controlled text.
_UNSAFE_TEXT = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]"
)
# A SARIF document is untrusted input: cap what one import can cost.
_MAX_SARIF_BYTES = 20_000_000
_MAX_SARIF_RESULTS = 10_000


class _Operational(Exception):
    """A failure that is about the run, not about the code being scanned."""


class _UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    """argparse exits 2 on a usage error; 2 means UNVERIFIED in this contract."""

    def error(self, message: str) -> None:  # type: ignore[override]
        raise _UsageError(message)


def _default_metrics_path() -> str:
    env = os.environ.get("SQG_BASELINE_METRICS")
    if env:
        return env
    return str(Path(__file__).resolve().parents[1] / "corpus" / "baseline_metrics.json")


def _exit_code(verdict: Verdict) -> int:
    return _EXIT_BY_VERDICT[verdict]


def gate_result(
    result: dict,
    *,
    profile: PolicyProfile,
    calibration: CalibrationConfig,
    ledger: CalibrationLedger,
    rules: Optional[Set[str]] = None,
) -> Verdict:
    """Apply the profile + ledger to a serialized result and rewrite its findings.

    ``rules`` scopes which native rules are reported AND which may block. The default
    is every rule: ``calibration.is_block_eligible`` already refuses any finding whose
    category is not blockable, so no separate blocked-rule list is needed here.
    """
    native = [finding_from_dict(d) for d in (result.get("findings") or [])]
    external = [finding_from_dict(d) for d in (result.get("external_findings") or [])]
    if rules is not None:
        native = [f for f in native if f.rule_id in rules]
    merged = dedupe_findings(merge_external_findings(native, external))

    verdict = decide(GateInput(
        findings=merged,
        diff_available=True,
        coverage=result.get("coverage"),
        block_mode=profile in BLOCKING_PROFILES,
        blocked_rules=rules if rules is not None else set(CAPABILITIES),
        profile=profile,
        calibration=calibration,
        ledger=ledger,
    ))
    result["findings"] = [finding_to_dict(f) for f in merged if f.source_engine == "sqg"]
    result["external_findings"] = [
        finding_to_dict(f) for f in merged if f.source_engine != "sqg"
    ]
    result["verdict"] = verdict.value
    result["profile"] = profile.value
    _refresh_analytics(result)
    return verdict


def _refresh_analytics(result: dict) -> None:
    """Keep the counters consistent with the findings actually reported.

    `run_scan` aggregates before the gate filters by ``--rules`` or merges an external
    lane. Leaving those counters alone would make the headline disagree with the list
    directly below it.
    """
    analytics = result.get("analytics")
    if not isinstance(analytics, dict):
        return
    findings = result.get("findings") or []
    by_confidence = {"CERTAIN": 0, "HIGH": 0, "MEDIUM": 0}
    by_rule: Dict[str, int] = {}
    by_file: Dict[str, int] = {}
    block_eligible = 0
    for f in findings:
        confidence = str(f.get("confidence") or "MEDIUM")
        by_confidence[confidence] = by_confidence.get(confidence, 0) + 1
        by_rule[f.get("rule_id", "unknown")] = by_rule.get(f.get("rule_id", "unknown"), 0) + 1
        path = str(f.get("file_path") or "")
        by_file[path] = by_file.get(path, 0) + 1
        if f.get("block_eligible"):
            block_eligible += 1
    analytics.update({
        "total_findings": len(findings),
        "by_confidence": by_confidence,
        "by_rule": by_rule,
        "block_eligible": block_eligible,
        "top_files": [
            {"file_path": p, "count": n}
            for p, n in sorted(by_file.items(), key=lambda kv: kv[1], reverse=True)[:TOP_FILES]
        ],
    })


# --- external lanes ----------------------------------------------------------------

def _load_external(pattern_args: Sequence[str]) -> List[Finding]:
    if not pattern_args:
        return []
    paths: List[str] = []
    for pattern in pattern_args:
        matched = sorted(glob.glob(pattern, recursive=True))
        if not matched:
            raise _Operational(f"--ingest-sarif matched no files: {pattern}")
        paths.extend(matched)

    imported: List[Finding] = []
    for path in dict.fromkeys(paths):
        try:
            size = os.path.getsize(path)
        except OSError as exc:
            raise _Operational(f"cannot read SARIF {path}: {exc}") from exc
        if size > _MAX_SARIF_BYTES:
            raise _Operational(
                f"SARIF file is {size} bytes (limit {_MAX_SARIF_BYTES}): {path}"
            )
        try:
            with open(path, encoding="utf-8") as handle:
                document = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            raise _Operational(f"cannot read SARIF {path}: {exc}") from exc
        try:
            imported.extend(import_sarif(document))
        except SarifError as exc:
            raise _Operational(f"{path}: {exc}") from exc
        if len(imported) > _MAX_SARIF_RESULTS:
            raise _Operational(
                f"more than {_MAX_SARIF_RESULTS} SARIF results; refusing to import"
            )
    # Redaction + fingerprints for the external lane, same as native findings.
    return finalize(imported)


# --- shared arguments ---------------------------------------------------------------

def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--profile", default="pr_advisory",
        choices=[p.value for p in PolicyProfile],
        help="policy profile; only strict_ci/local_audit may block, and only with a "
             "measured calibration ledger",
    )
    parser.add_argument(
        "--format", default="text", choices=["text", "json", "sarif", "markdown"],
        dest="format",
    )
    parser.add_argument("--output", help="write the report here instead of stdout")
    parser.add_argument(
        "--verdict-file",
        help="also write {verdict, exit_code, profile} as JSON here (for CI wrappers)",
    )
    parser.add_argument(
        "--receipt", help="also write a compact Markdown PR receipt here",
    )
    parser.add_argument(
        "--ingest-sarif", action="append", default=[], metavar="GLOB",
        help="import SARIF 2.1.0 file(s) into the isolated EXTERNAL_ADVISORY lane",
    )
    parser.add_argument(
        "--offline", action="store_true",
        help="stub every network boundary; registry-backed checks report as inconclusive",
    )
    parser.add_argument(
        "--rules", help="comma-separated rule ids to report and consider for blocking",
    )
    parser.add_argument(
        "--min-lcb", type=float, default=0.95, dest="min_lcb",
        help="minimum Wilson 95%% lower bound of precision before a rule may block",
    )
    parser.add_argument("--metrics", default=None, help="calibration metrics JSON path")


def _build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="sqg", description="AI Slop Quarantine Guard CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a directory")
    scan.add_argument("path")
    _add_common(scan)
    scan.set_defaults(func=cmd_scan)

    pr = sub.add_parser("pr", help="scan only a git diff")
    pr.add_argument("--base", default="origin/main")
    pr.add_argument("--head", default="HEAD")
    pr.add_argument("--staged", action="store_true",
                    help="analyze the index (for a pre-commit hook)")
    _add_common(pr)
    pr.set_defaults(func=cmd_pr)

    board = sub.add_parser("scoreboard", help="score the proof corpus")
    board.add_argument("--strict", action="store_true",
                       help="exit 1 on a regression against the committed baseline")
    board.add_argument("--metrics", default=None)
    board.add_argument(
        "--write-metrics", metavar="PATH", default=None,
        help="write the measured baseline document (tp/fp/precision) and exit",
    )
    board.set_defaults(func=cmd_scoreboard)

    corpus = sub.add_parser("corpus", help="replay the proof corpus decision by decision")
    corpus_sub = corpus.add_subparsers(dest="corpus_command", required=True)
    replay = corpus_sub.add_parser(
        "replay",
        help="compare every declared decision against the real engine (exit 1 on mismatch)",
    )
    replay.add_argument("--rule", action="append", default=[],
                        help="only this rule id (repeatable)")
    replay.add_argument("--json", action="store_true", help="emit JSON instead of text")
    replay.set_defaults(func=cmd_corpus_replay)
    return parser


def _profile(args) -> PolicyProfile:
    return PolicyProfile(args.profile)


def _calibration(args) -> CalibrationConfig:
    return CalibrationConfig(min_block_precision_lcb=args.min_lcb)


def _rules(args) -> Optional[Set[str]]:
    if not args.rules:
        return None
    rules = {part.strip() for part in args.rules.split(",") if part.strip()}
    unknown = sorted(rules - set(CAPABILITIES))
    if unknown:
        raise _Operational(
            f"unknown rule id(s): {', '.join(unknown)}; known: {', '.join(sorted(CAPABILITIES))}"
        )
    return rules


def _ledger(args) -> CalibrationLedger:
    """Load the ledger; an EXPLICITLY named missing file is an operational error.

    The default path is allowed to be absent: an uncalibrated checkout must still
    scan, and nothing blocks without the file. But a caller who names `--metrics`
    has asked for that measurement, and silently scanning with an empty ledger would
    make a typo look like "calibrated, nothing to block" (independent review,
    2026-12-03).
    """
    if args.metrics:
        if not Path(args.metrics).is_file():
            raise _Operational(f"calibration metrics not found: {args.metrics}")
        return load_baseline_metrics(args.metrics)
    path = _default_metrics_path()
    if not Path(path).is_file():
        print(
            f"sqg: no calibration metrics at {path}; no rule can block on this run",
            file=sys.stderr,
        )
        return CalibrationLedger()
    return load_baseline_metrics(path)


def _write_verdict(path: str, result: dict) -> None:
    payload = {
        "schema": RESULT_SCHEMA,
        "verdict": result.get("verdict"),
        "exit_code": result.get("exit_code"),
        "profile": result.get("profile"),
    }
    Path(path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


# --- scan ---------------------------------------------------------------------------

def cmd_scan(args) -> int:
    path = Path(args.path)
    if not path.is_dir():
        raise _Operational(f"not a directory: {path}")
    try:
        ingested = walk_dir(str(path))
    except IngestError as exc:
        raise _Operational(f"could not read {path}: {exc}") from exc

    overrides = asyncio.run(_offline_overrides()) if args.offline else None
    result = asyncio.run(run_scan(
        ingested.files, ingested.skipped,
        overrides=overrides, suppressed=ingested.suppressed,
    ))
    result["schema"] = RESULT_SCHEMA
    result["command"] = "scan"
    result["target"] = str(path)
    result["external_findings"] = [finding_to_dict(f) for f in _load_external(args.ingest_sarif)]

    verdict = gate_result(
        result, profile=_profile(args), calibration=_calibration(args),
        ledger=_ledger(args), rules=_rules(args),
    )
    result["exit_code"] = _exit_code(verdict)
    if args.verdict_file:
        _write_verdict(args.verdict_file, result)
    _emit(result, args)
    return result["exit_code"]


# --- pr -----------------------------------------------------------------------------

def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=str(cwd), capture_output=True,
        encoding="utf-8", errors="replace",
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        raise _Operational(
            f"git {' '.join(args)} failed in {cwd}: {detail[-1] if detail else 'no output'}"
        )
    return proc.stdout


def _git_blob(cwd: Path, ref: str, path: str) -> Optional[str]:
    """The file's content at ``ref`` (":" = index), or None when it is absent."""
    proc = subprocess.run(
        ["git", "show", f"{ref}:{path}"], cwd=str(cwd), capture_output=True,
    )
    if proc.returncode != 0:
        return None
    if b"\x00" in proc.stdout:
        return None  # binary: the analyzers reason over text
    return proc.stdout.decode("utf-8", errors="replace")


def _git_batch_check(
    cwd: Path, ref: str, paths: Sequence[str]
) -> Dict[str, Optional[Tuple[str, int]]]:
    """One git process for every candidate: path -> (type, size) or None.

    A PR touches a handful of files but has a manifest on every ancestor of each, and
    most of those paths do not exist. Resolving them one ``git show`` at a time cost
    ~50 ms per subprocess on Windows — 200 candidates made a 60-file PR take 14 s.
    ``cat-file --batch-check`` answers all of them in one process, so a missing path
    costs a line rather than a process spawn.
    """
    safe = [p for p in paths if "\n" not in p]
    if not safe:
        return {}
    payload = "".join(f"{ref}:{p}\n" for p in safe).encode("utf-8")
    proc = subprocess.run(
        ["git", "cat-file", "--batch-check"], cwd=str(cwd), input=payload,
        capture_output=True,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or b"").decode("utf-8", errors="replace").strip().splitlines()
        raise _Operational(
            f"git cat-file failed in {cwd}: {detail[-1] if detail else 'no output'}"
        )
    lines = proc.stdout.decode("utf-8", errors="replace").splitlines()
    if len(lines) != len(safe):
        raise _Operational(
            f"git cat-file returned {len(lines)} rows for {len(safe)} paths"
        )
    out: Dict[str, Optional[Tuple[str, int]]] = {}
    for path, line in zip(safe, lines):
        if line.endswith(" missing"):
            out[path] = None
            continue
        parts = line.rsplit(" ", 2)
        if len(parts) != 3:
            out[path] = None
            continue
        _, obj_type, size = parts
        try:
            out[path] = (obj_type, int(size))
        except ValueError:
            out[path] = None
    return out


def _git_batch_contents(
    cwd: Path, ref: str, paths: Sequence[str]
) -> Dict[str, Optional[str]]:
    """One git process for the selected blobs; None for binary or unreadable."""
    safe = [p for p in paths if "\n" not in p]
    if not safe:
        return {}
    payload = "".join(f"{ref}:{p}\n" for p in safe).encode("utf-8")
    proc = subprocess.run(
        ["git", "cat-file", "--batch"], cwd=str(cwd), input=payload, capture_output=True,
    )
    if proc.returncode != 0:
        raise _Operational(f"git cat-file --batch failed in {cwd}")
    data = proc.stdout
    out: Dict[str, Optional[str]] = {}
    offset = 0
    for path in safe:
        newline = data.find(b"\n", offset)
        if newline < 0:
            raise _Operational("git cat-file --batch produced a truncated response")
        header = data[offset:newline]
        offset = newline + 1
        if header.endswith(b" missing"):
            out[path] = None
            continue
        parts = header.split(b" ")
        if len(parts) != 3:
            out[path] = None
            continue
        size = int(parts[2])
        body = data[offset:offset + size]
        offset += size
        if data[offset:offset + 1] == b"\n":
            offset += 1
        out[path] = None if b"\x00" in body else body.decode("utf-8", errors="replace")
    return out


def _git_fetcher(cwd: Path, ref: str, cache: Optional[Dict[str, Optional[str]]] = None):
    memo = cache if cache is not None else {}

    async def _fetch(path: str) -> Optional[str]:
        key = path.replace("\\", "/")
        if key not in memo:
            memo[key] = _git_blob(cwd, ref, key)
        return memo[key]

    return _fetch


def _git_fetch_four(cwd: Path, ref: str, cache: Optional[Dict[str, Optional[str]]] = None):
    """The four-argument contract SQG004/SQG005 expect; the repo/ref/token are ignored.

    A local repo has one ref and no token, so those arguments cannot change the answer.
    The alternative — leaving ``fetch_file`` unset — makes the analyzers fall back to
    the LIVE GitHub API and then assert on the missing repo/head/token, which is how
    the first self-scan reported SQG004/SQG005 as ERRORED.
    """
    one = _git_fetcher(cwd, ref, cache)

    async def _fetch(_repo, path, _ref, _token):
        return await one(path)

    return _fetch


def _added_lines_by_file(added: Iterable[Tuple[str, int, str]]) -> Dict[str, List[Tuple[int, str]]]:
    """Group parse_diff output into {path: [(line, content)]} — the analyzers' contract.

    A set of line numbers here makes every diff-based analyzer unpack an int
    (TypeError) and report ERRORED, which the gate then reads as UNVERIFIED. The shape
    is pinned by the worker's identical helper and by every PR test.
    """
    out: Dict[str, List[Tuple[int, str]]] = {}
    for path, line, content in added:
        out.setdefault(path, []).append((line, content))
    return out


async def _analyze_pr(
    root: Path, *, staged: bool, base: str, head: str, offline: bool
) -> dict:
    started = time.monotonic()
    if staged:
        diff_text = _git(root, "diff", "--cached", "--no-color", "--no-ext-diff", "--unified=3")
        ref = ":"
        target = "staged"
    else:
        _git(root, "rev-parse", "--verify", base)
        _git(root, "rev-parse", "--verify", head)
        diff_text = _git(
            root, "diff", "--no-color", "--no-ext-diff", "--unified=3", f"{base}...{head}"
        )
        ref = head
        target = f"{base}...{head}"

    added = parse_diff(diff_text)
    changed = sorted({path for path, _line, _content in added})

    candidates: List[str] = list(changed)
    seen = set(candidates)
    for path in changed:
        for candidate in _ancestor_manifest_paths(path):
            if candidate not in seen:
                seen.add(candidate)
                candidates.append(candidate)

    info = _git_batch_check(root, ref, candidates)
    selected: List[str] = []
    unread: List[str] = []
    total_bytes = 0
    for path in candidates:
        entry = info.get(path)
        if entry is None or entry[0] != "blob":
            if path in changed:
                unread.append(path)
            continue
        size = entry[1]
        if (
            len(selected) >= PR_FETCH_MAX_FILES
            or size > MAX_FILE_BYTES
            or total_bytes + size > PR_FETCH_MAX_BYTES
        ):
            if path in changed:
                unread.append(path)
            continue
        selected.append(path)
        total_bytes += size

    contents = _git_batch_contents(root, ref, selected)
    files: Dict[str, str] = {}
    for path in selected:
        content = contents.get(path)
        if content is None:
            if path in changed:
                unread.append(path)
            continue
        files[path] = content

    overrides = await _offline_overrides() if offline else None
    if overrides is not None:
        _NET_BOUNDARY["query_batch"] = overrides["query_batch"]
        _NET_BOUNDARY["fetch_license"] = overrides["fetch_license"]
        check_exists = overrides["check_exists"]
        created_fn = overrides["created_fn"]
        verify_action_ref = overrides["verify_action_ref"]
        oci_verify = overrides["verify_oci_tag"]
        sdk_surface = overrides["fetch_sdk_surface"]
    else:
        _NET_BOUNDARY["query_batch"] = cached_osv_batch
        _NET_BOUNDARY["fetch_license"] = cached_license
        check_exists = cached_existence
        created_fn = cached_registry_created
        verify_action_ref = check_action_ref
        oci_verify = verify_oci_tag
        sdk_surface = fetch_sdk_surface
    _FETCH_BOUNDARY["fetch_file"] = _git_fetch_four(root, ref, dict(contents))

    repo_context = {
        "repo": str(root),
        "head_sha": ref,
        "token": "",
        "files": files,
        "ast_cache": BoundedAstCache(
            settings.scan_ast_cache_entries, settings.scan_ast_cache_bytes
        ),
        "workspace_names": collect_workspace_names(files),
        "fetch_file": _git_fetcher(root, ref, dict(contents)),
        "added_by_file": _added_lines_by_file(added),
        "check_exists": check_exists,
        "created_fn": created_fn,
        "verify_action_ref": verify_action_ref,
        "verify_oci_tag": oci_verify,
        "fetch_sdk_surface": sdk_surface,
        "mode": "pr",
    }

    census = take_census(files)
    disabled = settings.disabled_analyzer_ids
    findings: List[Finding] = []
    coverages: List[RuleCoverage] = []
    for rule_id, runner in _PR_RUNNERS:
        if rule_id in disabled:
            coverages.append(RuleCoverage(
                rule_id, CAPABILITIES[rule_id].title if rule_id in CAPABILITIES else rule_id,
                NOT_RUN_DISABLED, detail="switched off by DISABLED_ANALYZERS",
            ))
            continue
        coverage = plan_rule(rule_id, census)
        if not coverage.covered and coverage.status == NOT_APPLICABLE:
            coverages.append(coverage)
            continue
        issues: list = []
        scoped = {**repo_context, "coverage_issues": issues}
        try:
            findings += await _run_analyzer(
                rule_id, lambda runner=runner, ctx=scoped: runner(ctx, diff_text),
                ANALYZER_BUDGET,
            )
        except asyncio.TimeoutError:
            coverage.status = TIMED_OUT
            coverage.detail = f"exceeded its {ANALYZER_BUDGET:.0f}s budget and was stopped"
        except Exception as exc:  # noqa: BLE001 - one broken rule must not void the run
            coverage.status = ERRORED
            coverage.detail = f"failed with an internal error: {exc}"[:300]
        note_analyzer_issues(coverage, issues)
        coverages.append(coverage)

    findings = dedupe_findings(apply_block_eligibility(finalize(findings)))

    final_by_rule: Dict[str, int] = {}
    for finding in findings:
        final_by_rule[finding.rule_id] = final_by_rule.get(finding.rule_id, 0) + 1
    for coverage in coverages:
        coverage.findings = final_by_rule.get(coverage.rule_id, 0)

    engine_status = await asyncio.to_thread(probe_all_cached)
    note_missing_engines(coverages, rules_missing_an_engine(engine_status))

    coverage_summary = summarize(coverages, unexamined_count=len(unread))
    files_read = sum(1 for path in changed if path in files)
    analytics = aggregate(
        findings, files_read, [], coverage_summary, [],
        files_total=len(changed),
        unexamined_by_reason={"unread": len(unread)} if unread else {},
        budget_bytes=PR_FETCH_MAX_BYTES,
    )
    verdict = decide(GateInput(
        findings=findings, coverage=coverage_summary, block_mode=False,
    ))
    analytics["verdict"] = verdict.value
    return {
        "schema": RESULT_SCHEMA,
        "command": "pr",
        "target": target,
        "base": base if not staged else "",
        "head": head if not staged else "",
        "verdict": verdict.value,
        "findings": [finding_to_dict(f) for f in findings],
        "external_findings": [],
        "analytics": analytics,
        "coverage": coverage_summary,
        "files_total": len(changed),
        "files_read": files_read,
        "unexamined_files": len(unread),
        "unexamined_by_reason": {"unread": len(unread)} if unread else {},
        "unread_paths": sorted(unread),
        "truncated": False,
        "budget_bytes": PR_FETCH_MAX_BYTES,
        "groups": summarize_groups(group_findings(findings)),
        "engine_versions": {
            name: status.version for name, status in engine_status.items() if status.available
        },
        "skipped": [],
        "suppressed": [],
        "duration_ms": int((time.monotonic() - started) * 1000),
    }


def cmd_pr(args) -> int:
    root = Path.cwd()
    result = asyncio.run(_analyze_pr(
        root, staged=args.staged, base=args.base, head=args.head, offline=args.offline,
    ))
    result["external_findings"] = [finding_to_dict(f) for f in _load_external(args.ingest_sarif)]
    verdict = gate_result(
        result, profile=_profile(args), calibration=_calibration(args),
        ledger=_ledger(args), rules=_rules(args),
    )
    result["exit_code"] = _exit_code(verdict)
    if args.verdict_file:
        _write_verdict(args.verdict_file, result)
    _emit(result, args)
    return result["exit_code"]


# --- scoreboard and corpus replay ---------------------------------------------------

def cmd_scoreboard(args) -> int:
    try:
        report: DecisionReport = asyncio.run(score_corpus())
    except CorpusUnavailable as exc:
        raise _Operational(str(exc)) from exc
    print(report.render())
    if args.write_metrics:
        document = report.board.metrics_document(generated_on=date.today().isoformat())
        Path(args.write_metrics).write_text(
            json.dumps(document, indent=2) + "\n", encoding="utf-8"
        )
        print(f"\nwrote baseline metrics to {args.write_metrics}")
    # A decision mismatch is not a "regression against a baseline" — it is the corpus
    # and the engine disagreeing about a fact. Comparing against a baseline cannot
    # excuse it, so it fails in both modes.
    if not report.ok:
        return EXIT_POLICY
    if not args.strict:
        return EXIT_CLEAN

    baseline = load_baseline(args.metrics or _default_metrics_path())
    if baseline is None:
        raise _Operational(
            "no committed baseline metrics to compare against "
            f"({args.metrics or _default_metrics_path()}); write one before using --strict"
        )
    problems = regressions(report.board, baseline)
    if problems:
        print("\nREGRESSIONS")
        for problem in problems:
            print(f"- {problem}")
        return EXIT_POLICY
    print("\nNo regressions against the committed baseline.")
    return EXIT_CLEAN


def cmd_corpus_replay(args) -> int:
    """`sqg corpus replay` — the CI gate for decision-level accuracy.

    Exit 1 on ANY mismatch, including a declaration that no finding satisfies. `--rule`
    narrows the report so a developer iterating on one rule is not drowned by the rest;
    it deliberately does not narrow the exit code to only that rule's cases, because a
    run that hides half the corpus is not evidence about the corpus.
    """
    try:
        report: DecisionReport = asyncio.run(score_corpus())
    except CorpusUnavailable as exc:
        raise _Operational(str(exc)) from exc

    # The exit code is computed from the UNFILTERED report. `--rule` narrows what is
    # PRINTED; it must not narrow what is enforced, or a developer iterating with
    # `--rule SQG012` gets a clean exit while an SQG011 decision is missing — the
    # docstring above promises exactly that and the code used to contradict it
    # (independent review, 2026-12-04).
    overall_ok = report.ok
    wanted = {rule.upper() for rule in args.rule}
    if wanted:
        unknown = sorted(wanted - set(CAPABILITIES))
        if unknown:
            raise _Operational(
                f"unknown rule id(s): {', '.join(unknown)}; known: {', '.join(sorted(CAPABILITIES))}"
            )
        filtered_board = Scoreboard()
        filtered_board.strata = {
            key: value for key, value in report.board.strata.items() if key[0] in wanted
        }
        report = DecisionReport(
            board=filtered_board,
            mismatches=[m for m in report.mismatches if m.rule_id in wanted],
        )

    if args.json:
        print(json.dumps({
            "ok": overall_ok,
            "unit": "decision",
            "strata": [
                s.to_dict()
                for s in sorted(report.board.strata.values(),
                                key=lambda s: (s.rule_id, s.input_class))
            ],
            "mismatches": [
                {"fixture": m.fixture, "kind": m.kind, "rule_id": m.rule_id,
                 "input_class": m.input_class, "detail": m.detail}
                for m in report.mismatches
            ],
        }, indent=2))
    elif wanted:
        print(report.board.render())
        if report.mismatches:
            print(f"\nMISMATCHES ({len(report.mismatches)})")
            for mismatch in report.mismatches:
                print(f"- {mismatch}")
        else:
            print("\nEvery declared decision matched; no unexpected findings.")
    else:
        print(report.render())

    return EXIT_CLEAN if overall_ok else EXIT_POLICY


# --- rendering ----------------------------------------------------------------------

def _ordered(findings: Sequence[dict]) -> List[dict]:
    return sorted(findings, key=lambda f: (
        _TIER_ORDER.get(str(f.get("tier") or "HEURISTIC"), 9),
        _CONFIDENCE_ORDER.get(str(f.get("confidence") or "MEDIUM"), 9),
        str(f.get("file_path") or ""),
        int(f.get("line_start") or 0),
    ))


def _scope_lines(result: dict) -> List[str]:
    analytics = result.get("analytics") or {}
    coverage = result.get("coverage") or {}
    unexamined = result.get("unexamined_files", analytics.get("unexamined_files", 0))
    lines = [
        f"- Files examined: {result.get('files_read', 0)} of {result.get('files_total', 0)}",
    ]
    if unexamined:
        lines.append(f"- Eligible files NOT read: {unexamined}")
        for reason, count in (result.get("unexamined_by_reason") or {}).items():
            lines.append(f"  - {reason}: {count}")
    skipped = result.get("skipped") or []
    if skipped:
        lines.append(f"- Files skipped during ingest: {len(skipped)}")
    gaps = [
        row for row in (coverage.get("rules") or [])
        if row.get("status") not in ("ran", "not_applicable")
    ]
    if gaps:
        lines.append("- Checks that did not reach a conclusion:")
        for row in gaps:
            detail = row.get("detail") or row.get("status")
            lines.append(f"  - {row.get('rule_id')} ({row.get('status')}): {detail}")
    lines.append("")
    lines.append(
        "**Do not assume anything outside this scope is clean.** Unread files, "
        "unsupported languages and unfinished checks are UNKNOWN, not absent."
    )
    return lines


def _render_text(result: dict) -> str:
    analytics = result.get("analytics") or {}
    coverage = result.get("coverage") or {}
    target = result.get("target") or "(unknown)"
    lines = [
        "",
        "=" * 78,
        f"{str(result.get('command', 'scan')).upper():<8} {target}",
        f"verdict  {result.get('verdict')}  (profile {result.get('profile', '')})",
        f"content  files_read={result.get('files_read', 0)}/{result.get('files_total', 0)} "
        f"unexamined={result.get('unexamined_files', 0)} "
        f"skipped={analytics.get('files_skipped', 0)}   {result.get('duration_ms', 0)}ms",
        "=" * 78,
        "",
    ]
    lines.append(f"{'CHECK':<8} {'STATUS':<12} {'FOUND':>5}")
    lines.append("-" * 78)
    for row in coverage.get("rules") or []:
        lines.append(f"{row.get('rule_id', ''):<8} {str(row.get('status', '')):<12} "
                     f"{row.get('findings', 0):>5}")
        for gap in row.get("not_covered") or []:
            lines.append(f"{'':<8} not covered: {gap}")
    lines.append("")

    findings = _ordered(result.get("findings") or [])
    if not findings:
        lines.append("No findings in what was scanned.")
    else:
        lines.append(f"FINDINGS ({len(findings)})")
        lines.append("-" * 78)
        for f in findings:
            lines.append(
                f"[{f.get('tier')}/{f.get('confidence')}] {f.get('rule_id')}  "
                f"{f.get('file_path')}:{f.get('line_start')}"
            )
            lines.append(f"    {f.get('message')}")
            witness = f.get("witness")
            if isinstance(witness, dict):
                lines.append(
                    f"    witness: {witness.get('kind')} — {witness.get('authority')} "
                    f"→ {witness.get('observed')}"
                )
    external = _ordered(result.get("external_findings") or [])
    if external:
        lines.append("")
        lines.append(f"EXTERNAL ADVISORIES ({len(external)}) — cannot block")
        lines.append("-" * 78)
        for f in external:
            lines.append(f"{f.get('rule_id')}  {f.get('file_path')}:{f.get('line_start')}")
            lines.append(f"    {f.get('message')}")
    return "\n".join(lines)


def _render_markdown(result: dict) -> str:
    proven = [f for f in result.get("findings") or [] if f.get("tier") == "PROVEN"]
    heuristic = [f for f in result.get("findings") or [] if f.get("tier") != "PROVEN"]
    external = result.get("external_findings") or []
    lines = [
        f"# AI Slop Quarantine Guard — {result.get('target') or ''}".rstrip(),
        "",
        f"**Verdict: `{result.get('verdict')}`** · profile `{result.get('profile', '')}` · "
        f"{len(proven)} proven · {len(heuristic)} heuristic · {len(external)} external",
        "",
        "## Verification scope & blind spots",
        "",
        *_scope_lines(result),
        "",
        f"## Proven findings — {len(proven)}",
        "",
    ]
    if not proven:
        lines += ["None. Nothing below this heading is a machine-checkable claim.", ""]
    for f in proven:
        lines.append(f"### {f.get('rule_id')} — `{f.get('file_path')}:{f.get('line_start')}`")
        lines.append(f"- {f.get('message')}")
        witness = f.get("witness")
        if isinstance(witness, dict):
            lines.append(
                f"- Witness: {witness.get('kind')} — {witness.get('authority')} → "
                f"{witness.get('observed')}"
            )
        lines.append("")

    lines += [f"## Heuristic findings — {len(heuristic)}", ""]
    if not heuristic:
        lines.append("None.")
    else:
        by_rule: Dict[str, List[dict]] = {}
        for f in heuristic:
            by_rule.setdefault(str(f.get("rule_id")), []).append(f)
        for rule_id in sorted(by_rule):
            bucket = by_rule[rule_id]
            files = {f.get("file_path") for f in bucket}
            samples = ", ".join(
                f"`{f.get('file_path')}:{f.get('line_start')}`" for f in bucket[:3]
            )
            lines.append(
                f"- **{rule_id}** — {len(bucket)} occurrence(s) in {len(files)} file(s); "
                f"sample: {samples}"
            )
    lines.append("")

    if external:
        lines += [f"## External advisories — {len(external)} (cannot block)", ""]
        for f in external:
            lines.append(
                f"- `{f.get('rule_id')}` {f.get('message')} "
                f"(`{f.get('file_path')}:{f.get('line_start')}`)"
            )
        lines.append("")
    return "\n".join(lines)


def _render_receipt(result: dict) -> str:
    proven = [f for f in result.get("findings") or [] if f.get("tier") == "PROVEN"]
    heuristic = [f for f in result.get("findings") or [] if f.get("tier") != "PROVEN"]
    external = result.get("external_findings") or []
    coverage = result.get("coverage") or {}
    lines = [
        RECEIPT_MARKER,
        RECEIPT_HEADING,
        "",
        f"- **Verdict:** `{result.get('verdict')}` (profile `{result.get('profile', '')}`)",
        f"- **Findings:** {len(proven) + len(heuristic) + len(external)} "
        f"({len(proven)} proven · {len(heuristic)} heuristic · {len(external)} external)",
        f"- **Coverage:** {coverage.get('rules_ran', 0)} of "
        f"{coverage.get('rules_applicable', 0)} applicable checks ran; "
        f"{result.get('unexamined_files', 0)} file(s) unread",
    ]
    findings = _ordered(result.get("findings") or [])
    if findings:
        lines += ["", f"<details><summary>Findings ({len(findings)})</summary>", ""]
        for f in findings[:10]:
            lines.append(
                f"- `[{f.get('tier')}]` `{f.get('rule_id')}` "
                f"{f.get('file_path')}:{f.get('line_start')} — {f.get('message')}"
            )
        if len(findings) > 10:
            lines.append(f"- …and {len(findings) - 10} more")
        lines += ["", "</details>"]
    gaps = [
        row for row in (coverage.get("rules") or [])
        if row.get("status") not in ("ran", "not_applicable")
    ]
    if gaps:
        lines += ["", "<details><summary>Checks that did not conclude</summary>", ""]
        for row in gaps:
            lines.append(f"- `{row.get('rule_id')}` {row.get('status')}")
        lines += ["", "</details>"]
    lines += ["", "<sub>Nothing outside this scope is known to be clean.</sub>"]
    return "\n".join(lines)


def _emit(result: dict, args) -> None:
    if args.format == "json":
        text = json.dumps(result, indent=2, default=str)
    elif args.format == "sarif":
        text = json.dumps(build_sarif(result), indent=2)
    elif args.format == "markdown":
        text = _render_markdown(result)
    else:
        text = _render_text(result)

    text = _UNSAFE_TEXT.sub("", text)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    if args.receipt:
        receipt = _UNSAFE_TEXT.sub("", _render_receipt(result))
        Path(args.receipt).write_text(receipt + "\n", encoding="utf-8")


# --- entry point --------------------------------------------------------------------

def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except _UsageError as exc:
        print(f"sqg: {exc}", file=sys.stderr)
        return EXIT_OPERATIONAL

    try:
        return int(args.func(args))
    except _Operational as exc:
        print(f"sqg: {exc}", file=sys.stderr)
        return EXIT_OPERATIONAL
    except CorpusUnavailable as exc:
        print(f"sqg: {exc}", file=sys.stderr)
        return EXIT_OPERATIONAL
    except (ValueError, OSError) as exc:
        # CalibrationConfig validation, malformed metrics, unwritable output.
        print(f"sqg: {exc}", file=sys.stderr)
        return EXIT_OPERATIONAL
    except Exception:  # noqa: BLE001 - a crash is operational, never a FLAGGED verdict
        # Anything unforeseen (a TypeError from an analyzer returning the wrong shape)
        # must not exit 1: the CI wrapper reads 1 as "policy failure". Exit 3 and show
        # the traceback, because this is a bug in the tool, not a fact about the code.
        traceback.print_exc()
        print("sqg: internal error (see traceback above); no verdict was reached", file=sys.stderr)
        return EXIT_OPERATIONAL


if __name__ == "__main__":
    sys.exit(main())

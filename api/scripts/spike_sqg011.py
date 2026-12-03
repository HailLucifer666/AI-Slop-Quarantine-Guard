"""Gate G3 — measure SQG011 before anyone is asked to trust it.

    python scripts/spike_sqg011.py [--repos 10] [--workdir DIR] [--json PATH] [--offline]

Three measurements, and a number is only printed if it was actually observed:

1. **Synthetic corpus (deterministic, no network).** 16 planted hallucinations and 4
   valid call sites against a synthetic wheel. Detection rate and false positives.
2. **Real repositories.** Shallow-clone each pinned repo, run the real analyzer with the
   real wheel fetcher, and measure: import-resolution rate (external import roots that
   resolved to a pinned distribution whose wheel loaded), clean surface-extraction rate,
   judged call sites, and every finding produced on working code (each one is a
   candidate false positive that must be explained).
3. **mypy comparison.** Run mypy on the synthetic cases with the package absent, and
   record what it reports. The point is not that mypy is bad — it is that its signal
   needs the environment to hold the exact package, which is the thing a zero-execution
   reviewer does not have.

The gate thresholds (from the plan) are printed beside the measured values and are NOT
applied here: this script measures, a human decides. A repo that cannot be cloned is
recorded as unavailable, never as a pass.
"""

from __future__ import annotations

import argparse
import asyncio
import io
import json
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.analyzers.base import finalize  # noqa: E402
from app.analyzers.sdk_hallucinations import check_sdk_hallucinations  # noqa: E402
from app.ingest import walk_dir  # noqa: E402
from app.sdk_index import (  # noqa: E402
    WheelSurface,
    fetch_sdk_surface,
    surface_from_wheel_bytes,
)

# Every candidate has the exact-pin file SQG011 needs (checked 2026-12-03). The commit
# is NOT pre-written here: a guessed SHA would make the report a claim about a tree
# nobody measured. Each run resolves HEAD locally, prints it, and writes it into the
# JSON — so the numbers are reproducible from the recorded SHA, and a commit nobody
# invented appears nowhere.
REPOS: List[str] = [
    "pydantic/pydantic",
    "fastapi/fastapi",
    "encode/starlette",
    "encode/httpx",
    "tiangolo/typer",
    "tiangolo/sqlmodel",
    "pallets/flask",
    "pytest-dev/pytest",
    "python-poetry/poetry",
    "openai/openai-python",
    "anthropics/anthropic-sdk-python",
    "Textualize/rich",
    "pydantic/pydantic-ai",
]


@dataclass
class SyntheticCase:
    name: str
    source: str
    expect_finding: bool


@dataclass
class RepoResult:
    repo: str
    commit: str = ""
    status: str = "unavailable"
    detail: str = ""
    seconds: float = 0.0
    python_files: int = 0
    import_sites: int = 0
    external_roots: int = 0
    roots_with_pin: int = 0
    roots_resolved: int = 0
    distributions_pinned: int = 0
    distributions_considered: int = 0
    distributions_needed: int = 0
    surfaces_loaded: int = 0
    surfaces_unavailable: int = 0
    unavailable_reasons: List[str] = field(default_factory=list)
    extraction_failed: int = 0
    judged_calls: int = 0
    judged_keywords: int = 0
    unresolved_calls: int = 0
    tolerant_calls: int = 0
    findings: int = 0
    finding_samples: List[str] = field(default_factory=list)


SYNTHETIC_STUB = """\
class Messages:
    def create(self, *, max_tokens: int = 0, model: str = ""): ...

class Client:
    messages: Messages

    def __init__(self, *, api_key: str = "", timeout: float = 1.0): ...
"""


def _synthetic_wheel() -> WheelSurface:
    files = {
        "sdk/__init__.pyi": "from ._client import Client as Client\n",
        "sdk/_client.pyi": SYNTHETIC_STUB,
        "sdk/types/__init__.pyi": "class TextBlock: ...\n",
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, source in files.items():
            archive.writestr(name, source)
    surface = surface_from_wheel_bytes(
        buffer.getvalue(), "sdk", "1.0.0",
        wheel_url="https://example.invalid/sdk-1.0.0-py3-none-any.whl",
        wheel_sha256="b" * 64,
    )
    assert isinstance(surface, WheelSurface)
    return surface


def _synthetic_cases() -> List[SyntheticCase]:
    cases: List[SyntheticCase] = []
    invented = [
        "FakeClient", "AsyncAnthropicClient", "MessageStream", "ChatSession",
        "ResponseParser", "TokenCounter", "BatchJob", "EmbeddingStore",
    ]
    for index, symbol in enumerate(invented):
        cases.append(SyntheticCase(
            f"invented_import_{index}",
            f"from sdk import {symbol}\n",
            True,
        ))
    for index in range(4):
        cases.append(SyntheticCase(
            f"invented_constructor_kwarg_{index}",
            "from sdk import Client\n\n\n"
            f"def make():\n    return Client(api_key='x', max_output_tokens={index})\n",
            True,
        ))
    for index in range(4):
        cases.append(SyntheticCase(
            f"invented_method_kwarg_{index}",
            "import sdk\n\n\n"
            "def ask(client: sdk.Client):\n"
            f"    return client.messages.create(max_output_tokens={index})\n",
            True,
        ))
    valid = [
        "from sdk import Client\n",
        "from sdk.types import TextBlock\n",
        "from sdk import Client\n\n\ndef make():\n    return Client(api_key='x')\n",
        "import sdk\n\n\ndef ask(client: sdk.Client):\n"
        "    return client.messages.create(max_tokens=5, model='m')\n",
    ]
    for index, source in enumerate(valid):
        cases.append(SyntheticCase(f"valid_{index}", source, False))
    return cases


async def _run_synthetic() -> dict:
    surface = _synthetic_wheel()

    async def fetch(_name: str, _version: str):
        return surface

    detected = 0
    hallucinations = 0
    false_positives = 0
    valid_sites = 0
    misses: List[str] = []
    for case in _synthetic_cases():
        files = {"requirements.txt": "sdk==1.0.0\n", "app/case.py": case.source}
        context = {
            "files": files,
            "added_by_file": {
                path: list(enumerate(content.splitlines(), 1))
                for path, content in files.items()
            },
            "fetch_sdk_surface": fetch,
            "coverage_issues": [],
        }
        findings = finalize(await check_sdk_hallucinations("", context))
        if case.expect_finding:
            hallucinations += 1
            if findings:
                detected += 1
            else:
                misses.append(case.name)
        else:
            valid_sites += 1
            if findings:
                false_positives += 1
    return {
        "hallucinations": hallucinations,
        "detected": detected,
        "detection_rate": round(detected / hallucinations, 4) if hallucinations else None,
        "valid_call_sites": valid_sites,
        "false_positives": false_positives,
        "misses": misses,
    }


def _git(args: List[str], cwd: Optional[Path] = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args], cwd=str(cwd) if cwd else None,
        capture_output=True, text=True, timeout=180,
    )


def _clone(repo: str, workdir: Path) -> tuple:
    """Clone one repo and return (root, resolved commit, error)."""
    target = workdir / repo.replace("/", "__")
    if not target.is_dir():
        result = _git(
            ["clone", "--depth", "1", "-q", f"https://github.com/{repo}.git", str(target)]
        )
        if result.returncode != 0:
            return None, "", (result.stderr or result.stdout).strip()[:200]
    head = _git(["rev-parse", "HEAD"], cwd=target)
    commit = head.stdout.strip() if head.returncode == 0 else ""
    return target, commit, ""


async def _measure_repo(repo: str, root: Path) -> RepoResult:
    result = RepoResult(repo=repo)
    started = time.monotonic()
    try:
        ingested = walk_dir(str(root))
    except Exception as exc:  # noqa: BLE001 — a measurement must record, not crash
        result.detail = f"ingest failed: {exc}"[:200]
        return result
    files = ingested.files
    if not files:
        result.detail = "no files ingested"
        return result
    stats: dict = {}
    context = {
        "files": files,
        "added_by_file": {
            path: list(enumerate(content.splitlines(), 1))
            for path, content in files.items()
        },
        "fetch_sdk_surface": fetch_sdk_surface,
        "coverage_issues": [],
        "sqg011_stats": stats,
    }
    findings = finalize(await check_sdk_hallucinations("", context))
    result.status = "measured"
    result.seconds = round(time.monotonic() - started, 2)
    result.python_files = int(stats.get("python_files", 0))
    result.import_sites = int(stats.get("import_sites", 0))
    result.external_roots = int(stats.get("external_roots", 0))
    result.roots_with_pin = int(stats.get("roots_with_pin", 0))
    result.roots_resolved = int(stats.get("roots_resolved", 0))
    result.distributions_pinned = int(stats.get("distributions_pinned", 0))
    result.distributions_considered = int(stats.get("distributions_considered", 0))
    result.distributions_needed = int(stats.get("distributions_needed", 0))
    result.surfaces_loaded = int(stats.get("surfaces_loaded", 0))
    result.surfaces_unavailable = int(stats.get("surfaces_unavailable", 0))
    result.unavailable_reasons = list(stats.get("unavailable_reasons", []))
    result.judged_calls = int(stats.get("judged_calls", 0))
    result.judged_keywords = int(stats.get("judged_keywords", 0))
    result.unresolved_calls = int(stats.get("unresolved_calls", 0))
    result.tolerant_calls = int(stats.get("tolerant_calls", 0))
    result.findings = len(findings)
    for finding in findings[:10]:
        result.finding_samples.append(
            f"{finding.file_path}:{finding.line_start} {finding.message[:140]}"
        )
    result.extraction_failed = sum(
        1 for issue in context["coverage_issues"] if "extract_failed" in issue.code
    )
    return result


def _mypy_comparison(workdir: Path) -> dict:
    cases = {case.name: case for case in _synthetic_cases() if case.expect_finding}
    target = workdir / "mypy_probe"
    target.mkdir(exist_ok=True)
    (target / "requirements.txt").write_text("sdk==1.0.0\n", encoding="utf-8")
    observed: Dict[str, str] = {}
    for name, case in cases.items():
        path = target / f"{name}.py"
        path.write_text(case.source, encoding="utf-8")
        completed = subprocess.run(
            [sys.executable, "-m", "mypy", "--no-error-summary", "--show-error-codes",
             "--no-incremental", str(path)],
            capture_output=True, text=True, timeout=180,
        )
        output = (completed.stdout + completed.stderr).strip().splitlines()
        codes = sorted({
            part.split("[", 1)[1].rstrip("]")
            for line in output
            for part in [line]
            if "[" in part and part.endswith("]")
        })
        observed[name] = ", ".join(codes) if codes else "no error"
    return observed


def _table(results: List[RepoResult], synthetic: dict, mypy_result: dict) -> str:
    lines = [
        "| Measurement | Value | Gate |",
        "|---|---|---|",
        f"| Synthetic detection ({synthetic['detected']}/{synthetic['hallucinations']}) "
        f"| {synthetic['detection_rate']} | 100% |",
        f"| Synthetic false positives | {synthetic['false_positives']}"
        f"/{synthetic['valid_call_sites']} | 0 |",
        f"| mypy cases caught | "
        f"{sum(1 for v in mypy_result.values() if v != 'no error')}"
        f"/{len(mypy_result)} | comparison only |",
        "",
        "| Repository | Commit | Status | Python files | Imports | External roots "
        "| Roots resolved | Pinned | Wheels loaded | Judged calls | Findings | Seconds |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for result in results:
        lines.append(
            f"| {result.repo} | {result.commit[:12] or '—'} | {result.status} "
            f"| {result.python_files} | {result.import_sites} "
            f"| {result.external_roots} "
            f"| {result.roots_resolved} ({result.roots_with_pin} pinned) "
            f"| {result.distributions_pinned} "
            f"| {result.surfaces_loaded}/{result.distributions_needed} "
            f"| {result.judged_calls} | {result.findings} | {result.seconds} |"
        )
    measured = [r for r in results if r.status == "measured"]
    if measured:
        roots = sum(r.external_roots for r in measured)
        pinned_roots = sum(r.roots_with_pin for r in measured)
        resolved = sum(r.roots_resolved for r in measured)
        needed = sum(r.distributions_needed for r in measured)
        loaded = sum(r.surfaces_loaded for r in measured)
        attempted = sum(r.distributions_considered for r in measured)
        pinned_rate = round(100 * resolved / pinned_roots, 1) if pinned_roots else 0
        all_rate = round(100 * resolved / roots, 1) if roots else 0
        lines.append(
            f"\nAggregate: {resolved}/{pinned_roots} PINNED import roots resolved to a "
            f"loaded wheel ({pinned_rate}%; gate 90%) — this is the gate metric, because "
            f"a root with no exact pin is outside the rule's domain by definition. "
            f"Against all {roots} external roots the same number is {all_rate}%. "
            f"{loaded}/{needed} attempted wheels loaded "
            f"({round(100 * loaded / needed, 1) if needed else 0}%; gate 95%), "
            f"{attempted} distributions considered before the per-scan cap, "
            f"{sum(r.judged_calls for r in measured)} judged calls, "
            f"{sum(r.findings for r in measured)} findings on working code."
        )
    return "\n".join(lines)


async def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="spike_sqg011.py")
    parser.add_argument("--repos", type=int, default=0,
                        help="how many of the frozen repo list to measure (0 = all)")
    parser.add_argument("--workdir", default="", help="clone location (default: temp)")
    parser.add_argument("--json", default="", help="write the raw measurements here")
    parser.add_argument("--skip-mypy", action="store_true")
    args = parser.parse_args(argv)

    workdir = Path(args.workdir) if args.workdir else Path(tempfile.mkdtemp(prefix="sqg-g3-"))
    workdir.mkdir(parents=True, exist_ok=True)
    selected = REPOS[: args.repos] if args.repos else REPOS

    print(f"workdir {workdir}")
    synthetic = await _run_synthetic()
    print(f"synthetic: {synthetic['detected']}/{synthetic['hallucinations']} detected, "
          f"{synthetic['false_positives']}/{synthetic['valid_call_sites']} false positives")

    results: List[RepoResult] = []
    for index, repo in enumerate(selected, 1):
        print(f"[{index}/{len(selected)}] {repo} …", flush=True)
        root, commit, error = _clone(repo, workdir)
        if root is None:
            results.append(RepoResult(repo=repo, detail=f"clone failed: {error}"))
            print(f"    unavailable: {error}")
            continue
        result = await _measure_repo(repo, root)
        result.commit = commit
        results.append(result)
        print(f"    {result.status} @ {commit[:12]}: {result.python_files} py files, "
              f"{result.surfaces_loaded}/{result.distributions_needed} wheels, "
              f"{result.judged_calls} judged calls, {result.findings} findings")

    mypy_result = {} if args.skip_mypy else _mypy_comparison(workdir)
    payload = {
        "synthetic": synthetic,
        "repos": [asdict(r) for r in results],
        "mypy": mypy_result,
    }
    print()
    print(_table(results, synthetic, mypy_result))
    if args.json:
        Path(args.json).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"\nwrote {args.json}")
    if not args.workdir:
        shutil.rmtree(workdir, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

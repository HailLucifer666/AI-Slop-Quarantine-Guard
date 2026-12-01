"""Codebase ingestion for whole-repo scans.

Three safe ways to get a codebase into an in-memory {path: content} map:
- `clone_repo(url)`  — shallow `git clone` of a public forge URL (read-only; code never executed).
- `read_zip(data)`   — entries read directly from the archive (no extraction → no zip-slip on disk).
- `walk_dir(path)`   — a local folder (dev only; gated by the caller).

Every path runs through the same guards: ignore-dirs, binary skip, and hard caps (per-file,
total bytes, file count). Over budget → the file is skipped and recorded, never silently dropped —
honoring the product's "never lie / fail-safe" promise.
"""

import hashlib
import io
import logging
import os
import shutil
import subprocess
import tempfile
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urlparse

import pathspec

from app.config import settings
from app.analyzers.paths import DOC_EXTENSIONS
from app.manifests import MANIFEST_ECOSYSTEM, VERSIONED_MANIFEST_ECOSYSTEM

logger = logging.getLogger(__name__)


@dataclass
class IngestResult:
    """Everything one ingestion produced, and everything it did NOT read.

    ``files_seen`` is the eligible universe the scanner could examine; ``files_read``
    is what reached the analyzers; ``unexamined_files`` is the difference, counted in
    FILES. A single ignored directory holding 11,000 files is one suppressed note and
    11,000 unexamined files — the previous implementation counted the note.

    ``skipped`` and ``suppressed`` stay separate because they have different causes
    and different wording: skipped means we looked and could not take it (cap,
    unreadable); suppressed means the scanned repository's own ignore rules excluded
    it. Both mean "not examined", which is what disqualifies a clean verdict.
    """

    files: Dict[str, str]
    skipped: List[str] = field(default_factory=list)
    suppressed: List[str] = field(default_factory=list)
    resolved_sha: Optional[str] = None
    files_seen: int = 0
    files_read: int = 0
    unexamined_files: int = 0
    unexamined_by_reason: Dict[str, int] = field(default_factory=dict)
    bytes_read: int = 0
    budget_bytes: int = 0
    truncated: bool = False
    counted: bool = False

    @property
    def unexamined_count(self) -> int:
        """Files the scan did not read. Legacy constructions fall back to entries."""
        if self.counted:
            return self.unexamined_files
        return len(self.skipped) + len(self.suppressed)


# Per-file ceilings, configurable. There is deliberately NO file-count or total-byte
# cap: the budget is derived from available memory (see memory_budget_bytes), so a
# repository is read in full whenever the machine can hold its text. A per-file cap
# remains because one 500 MB generated file is pathology, not source.
MAX_FILE_BYTES = settings.scan_file_max_bytes
LOCKFILE_MAX_BYTES = settings.scan_lockfile_max_bytes  # a lockfile this large is pathological
CLONE_TIMEOUT_S = settings.scan_clone_timeout_s
# Reading the checked-out commit is a local, instant operation; a short cap means a
# hung git can never delay a scan for provenance metadata.
_REV_PARSE_TIMEOUT_S = 10
# A repo-supplied ignore file is bounded like any other input: a crafted multi-GB
# .gitignore must not be read whole during the pre-pass.
_IGNORE_FILE_MAX_BYTES = 1 * 1024 * 1024
# Human-readable per-file skip notes are useful up to a point; the COUNT is always
# complete, only the individual lines are capped.
_MAX_SKIP_NOTES = 200
# Cold-cache file reads are latency-bound per file (Defender/filesystem), not
# throughput-bound. Eight readers cut a 15k-file cold ingest without changing order.
_READ_WORKERS = 8


def upload_directory() -> str:
    """The directory the API spools a zip into and the worker reads it from.

    A path under the OS temp dir by default (one host for local runs); compose sets
    UPLOAD_DIR to a named volume both services mount. Creating it here lets the worker
    validate a path even before the API has written one.
    """
    path = settings.upload_dir or os.path.join(tempfile.gettempdir(), "slopguard-uploads")
    os.makedirs(path, exist_ok=True)
    return path


def _available_memory_bytes() -> Optional[int]:
    """Free physical memory, or None when the platform will not say."""
    if os.name == "nt":
        try:
            import ctypes

            class _MemoryStatusEx(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            status = _MemoryStatusEx()
            status.dwLength = ctypes.sizeof(_MemoryStatusEx)
            # getattr, not ctypes.windll: the Linux mypy stubs do not define windll,
            # and a platform-specific ignore would be "unused" on the Windows run.
            windll = getattr(ctypes, "windll", None)
            if windll is None:
                return None
            if windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return int(status.ullAvailPhys)
        except (OSError, AttributeError, ValueError):
            return None
        return None
    try:
        with open("/proc/meminfo", "r", encoding="ascii", errors="ignore") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


def memory_budget_bytes() -> int:
    """How much decoded text this scan may hold, derived from real free memory.

    ``SCAN_MEMORY_BUDGET_MB`` overrides it. The 40% share leaves room for the
    findings themselves, the bounded AST cache, and the rest of the process; the
    512 MB floor keeps a tiny container from declaring every repository partial.
    When the OS will not report memory, 2 GB is the considered fallback — it is a
    safety default, not a repository-shape cap, and it is reported in the result.
    """
    if settings.scan_memory_budget_mb > 0:
        return settings.scan_memory_budget_mb * 1024 * 1024
    available = _available_memory_bytes()
    if available is None:
        return 2 * 1024 * 1024 * 1024
    return max(512 * 1024 * 1024, int(available * 0.40))


_SOURCE_EXTS = frozenset({
    ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".rs",
    ".java", ".kt", ".kts", ".rb", ".php", ".c", ".h", ".cc", ".cpp", ".hpp",
    ".cs", ".swift", ".scala", ".sh", ".bash", ".ps1", ".sql", ".vue", ".svelte",
    ".lua", ".dart", ".ex", ".exs", ".erl", ".hs", ".pl", ".r", ".m", ".mm",
    ".proto", ".tf", ".sol",
})
_DOC_EXTS = frozenset(DOC_EXTENSIONS)
_MANIFEST_NAMES = frozenset(MANIFEST_ECOSYSTEM) | frozenset(VERSIONED_MANIFEST_ECOSYSTEM)


def _priority_tier(rel: str) -> int:
    """Read order when the memory budget binds. Smallest, highest-signal first."""
    base = rel.rsplit("/", 1)[-1]
    if base in LOCKFILE_NAMES:
        return 0
    if base in _MANIFEST_NAMES:
        return 1
    ext = os.path.splitext(base)[1].lower()
    if ext in _SOURCE_EXTS:
        return 2
    if ext in _DOC_EXTS:
        return 3
    return 4


def _file_cap(rel: str) -> int:
    return LOCKFILE_MAX_BYTES if rel.rsplit("/", 1)[-1] in LOCKFILE_NAMES else MAX_FILE_BYTES

# Directories never worth scanning (vendored / generated / VCS). Findings inside
# build output, framework caches, and bundled dependency code are not the user's
# source — scanning them floods false positives (and duplicates each bundled lib
# across every serverless-function copy).
IGNORE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build", "out",
    ".venv", "venv", "env", "__pycache__", ".next", ".nuxt", "target",
    ".idea", ".vscode", "coverage", ".pytest_cache", ".mypy_cache", "bin", "obj",
    # Framework build output / caches / serverless bundles.
    ".vercel", ".output", "nitro-output", "dev-runtime", ".svelte-kit", ".turbo",
    ".cache", ".parcel-cache", ".serverless", ".terraform", ".angular", ".expo",
    ".docusaurus", ".astro", ".gradle",
    # AI/agent tooling scratch space. Real scans were reporting findings inside
    # `.claude/worktrees/<branch>/src/...` — a coding agent's checkout of the repo,
    # not the user's code, and often a stale copy of it. Counting those is both a
    # false positive and a duplicate of the same file in the real tree.
    ".claude", ".cursor", ".aider", "graphify-out", "strix_runs", ".codeium",
    # More language/tool caches that are never user source.
    ".ruff_cache", ".tox", ".nox", "site-packages", "Pods", ".dart_tool",
    ".terragrunt-cache", "htmlcov", ".nyc_output", ".sass-cache",
}

# Generated/bundled single files that aren't user source. Findings in these are noise:
# the code came from a build step, and the same issue (if real) lives in the source the
# bundle was built from.
_GENERATED_SUFFIXES = (
    ".min.js", ".min.css", ".bundle.js", ".chunk.js", ".map",
    ".pb.go", "_pb2.py", ".g.dart", ".freezed.dart", ".generated.ts", ".d.ts.map",
)

# The project's own ignore rules. .dockerignore is deliberately NOT honoured: it
# describes what enters a container image, not what the repository contains, and a
# bare line like `tests` (api/.dockerignore) hid real source from every scan (D1).
_IGNORE_SPEC_FILENAME = ".gitignore"


def _build_ignore_spec(lines: List[str]) -> Optional["pathspec.PathSpec"]:
    """Compile ONE ignore file's patterns (None on failure).

    Each file is compiled separately and applied relative to its own directory; see
    _collect_ignore_rules. Pooling every file's lines at the repository root turned a
    fixture's `*` into "ignore every top-level directory" (scan #40, 2026-11-29: 15,703
    files in, 43 read).
    """
    if not lines:
        return None
    # "gitignore" is the modern factory name; "gitwildmatch" is the long-standing
    # one (pathspec <=0.12). Prefer the former, fall back to the latter.
    for style in ("gitignore", "gitwildmatch"):
        try:
            return pathspec.PathSpec.from_lines(style, lines)
        except Exception:  # noqa: BLE001 — a bad pattern must never break a scan
            continue
    return None


@dataclass(frozen=True)
class _IgnoreRules:
    """One .gitignore, bound to the directory it lives in."""

    base: str  # "" for the repository root, else "packages/app"
    spec: "pathspec.PathSpec"


def _spec_decision(spec: "pathspec.PathSpec", rel: str) -> Optional[bool]:
    """True=ignored, False=explicitly unignored, None=no pattern matched.

    Git semantics: the LAST matching pattern in a file wins, and a negation is what
    lets a nested `.gitignore` keep an exception (`*` then `!.gitignore`).
    """
    decision: Optional[bool] = None
    for pattern in spec.patterns:
        try:
            if pattern.include is not None and pattern.match_file(rel):
                decision = pattern.include
        except (AttributeError, ValueError):
            continue
    return decision


def _collect_ignore_rules(root: str) -> List[_IgnoreRules]:
    """Every .gitignore in the tree, each scoped to its own directory.

    Nested files are read because they are content of the repository under
    examination; the pre-pass is bounded and contained so a crafted or symlinked
    ignore file cannot read the host or exhaust memory.
    """
    rules: List[_IgnoreRules] = []
    real_root = os.path.realpath(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS)
        if _IGNORE_SPEC_FILENAME not in filenames:
            continue
        path = os.path.join(dirpath, _IGNORE_SPEC_FILENAME)
        if not _within(real_root, path):
            continue
        try:
            if os.path.getsize(path) > _IGNORE_FILE_MAX_BYTES:
                continue
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                spec = _build_ignore_spec(fh.read().splitlines())
        except OSError:
            continue
        if spec is None:
            continue
        base = os.path.relpath(dirpath, root).replace(os.sep, "/")
        rules.append(_IgnoreRules("" if base == "." else base, spec))
    # Deepest first: its decision beats an ancestor's, matching git's precedence.
    rules.sort(key=lambda rule: rule.base.count("/") if rule.base else -1, reverse=True)
    return rules


def _ignored_by_rules(rules: List[_IgnoreRules], rel_dir: str) -> bool:
    """Apply the deepest ignore file that has an opinion about this DIRECTORY.

    Only directories are tested. Letting an ignore file decide about individual files
    once let one line (`credentials.py`) delete a finding while the report still said
    nothing was skipped; these patterns now prune subtrees only, the pruned file count
    is recorded, and a non-zero count disqualifies clean.
    """
    rel = rel_dir.replace("\\", "/")
    for rule in rules:
        if rule.base:
            prefix = rule.base + "/"
            if not rel.startswith(prefix):
                continue
            sub = rel[len(prefix):]
        else:
            sub = rel
        decision = _spec_decision(rule.spec, sub)
        if decision is not None:
            return decision
    return False


def _suppressed_note(rel_dir: str, files: Optional[int] = None) -> str:
    count = "" if files is None else f"{files} files "
    return f"{rel_dir} ({count}excluded by the repository's own ignore rules — not examined)"


def _zip_suppressed_prefix(rules: List[_IgnoreRules], rel: str) -> Optional[str]:
    """The first ancestor directory of `rel` the archive's own rules exclude."""
    parts = rel.replace("\\", "/").split("/")[:-1]
    for depth in range(1, len(parts) + 1):
        prefix = "/".join(parts[:depth]) + "/"
        if _ignored_by_rules(rules, prefix):
            return prefix
    return None

# Binary / non-source extensions to skip outright.
BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svg", ".pdf",
    ".zip", ".gz", ".tar", ".rar", ".7z", ".jar", ".war", ".class", ".exe",
    ".dll", ".so", ".dylib", ".o", ".a", ".bin", ".wasm", ".woff", ".woff2",
    ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".avi", ".webm", ".wav",
    ".db", ".sqlite", ".sqlite3", ".pyc",
}

# Lockfiles must reach the analyzers: for most of them, they are the ONLY place a
# dependency's exact resolved version is written down, and SQG004 needs an exact
# version to ask OSV whether it is known-vulnerable (see manifests.LOCKFILE_ECOSYSTEM).
# go.sum is ingested because other rules may read it as text, but it is NOT a version
# source: it is a checksum ledger for the module graph, and SQG004 reads Go's build
# list from go.mod instead (see the note in manifests.py).
#
# ".lock" used to sit in BINARY_EXTS, which silently dropped yarn.lock, poetry.lock
# and Cargo.lock from every scan — manifests.py registered parsers for all three and
# was never fed a single one. That is why a 794-file repo returned one vulnerability
# finding. They are also routinely larger than MAX_FILE_BYTES, so they are exempt from
# the per-file cap (bounded instead by LOCKFILE_MAX_BYTES) rather than being "skipped"
# at exactly the moment they matter most.
LOCKFILE_NAMES = frozenset({
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "npm-shrinkwrap.json",
    "poetry.lock", "Pipfile.lock", "uv.lock",
    "Cargo.lock", "go.sum", "Gemfile.lock", "composer.lock", "packages.lock.json",
})

# Public forge hosts allowed for clone (SSRF guard — no internal/arbitrary hosts).
ALLOWED_CLONE_HOSTS = {"github.com", "www.github.com", "gitlab.com", "bitbucket.org"}


class IngestError(ValueError):
    """Raised when a source can't be safely ingested (bad URL, clone failure)."""


def _is_ignored(rel_path: str) -> bool:
    parts = rel_path.replace("\\", "/").split("/")
    return any(part in IGNORE_DIRS for part in parts[:-1])


def _is_binary_name(name: str) -> bool:
    return os.path.splitext(name)[1].lower() in BINARY_EXTS


def _is_generated_name(base: str) -> bool:
    """True for minified/bundled/code-generated files (see _GENERATED_SUFFIXES)."""
    low = base.lower()
    return any(low.endswith(suffix) for suffix in _GENERATED_SUFFIXES)


def _decode(data: bytes) -> Optional[str]:
    """Decode bytes to text; return None if it looks binary."""
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def _is_candidate(rel: str) -> bool:
    """A file the analyzers could examine: not vendored, binary-by-name, or generated."""
    base = rel.replace("\\", "/").rsplit("/", 1)[-1]
    if _is_ignored(rel) or _is_binary_name(base):
        return False
    return base in LOCKFILE_NAMES or not _is_generated_name(base)


def _count_files_under(directory: str) -> int:
    """How many files a pruned directory holds, so the report counts files not notes."""
    count = 0
    for _dirpath, dirnames, filenames in os.walk(directory):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS and d != ".git"]
        count += len(filenames)
    return count


def _git_tracked_files(root: str) -> Optional[List[str]]:
    """Paths git considers part of this work tree, or None when git cannot say.

    ``--cached --others --exclude-standard`` is the set a developer sees: tracked
    files (even ones a .gitignore pattern happens to match) plus untracked files that
    are not ignored. Git applies nested .gitignore semantics correctly, which is the
    reason this replaces our hand-rolled pooling.
    """
    if shutil.which("git") is None:
        return None
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    try:
        probe = subprocess.run(
            ["git", "-C", root, "rev-parse", "--is-inside-work-tree"],
            capture_output=True, text=True, timeout=10, env=env,
        )
        if probe.returncode != 0 or probe.stdout.strip() != "true":
            return None
        listing = subprocess.run(
            ["git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            capture_output=True, timeout=60, env=env,
        )
        if listing.returncode != 0:
            return None
        return sorted(os.fsdecode(token) for token in listing.stdout.split(b"\x00") if token)
    except (OSError, subprocess.SubprocessError):
        return None


def _load_one(root: str, rel: str, size: int) -> tuple[Optional[str], str, int]:
    """Read one candidate file. Returns (text, status, bytes).

    ``status`` is ``read`` | ``too_large`` | ``unreadable`` | ``binary``. Kept free of
    shared mutation so the cold path can read files concurrently: a fresh clone on
    Windows spends most of its time waiting per file (Defender, filesystem), not on
    throughput — 120 MB took 230s serially and 14s warm.
    """
    cap = _file_cap(rel)
    if size > cap:
        return None, "too_large", 0
    try:
        with open(os.path.join(root, rel), "rb") as fh:
            raw = fh.read(cap + 1)
    except OSError:
        return None, "unreadable", 0
    if len(raw) > cap:  # the file grew between getsize and open
        return None, "too_large", 0
    text = _decode(raw)
    if text is None:
        return None, "binary", len(raw)
    return text, "read", len(raw)


def _within(real_root: str, path: str) -> bool:
    """True if `path` resolves to somewhere inside `real_root`.

    The scanned tree is attacker-controlled: `clone_repo` restores whatever mode-120000
    entries the repository committed as real symlinks. ``os.walk`` defaults to
    ``followlinks=False``, which prunes symlinked *directories* — but a symlinked FILE is
    yielded as an ordinary name and ``open()`` resolves it, so a committed
    ``notes.txt -> /root/.ssh/id_rsa`` would read the scanner host's own files into the
    scan set, where a secret match lands in Evidence.snippet and is served straight back
    out by GET /api/scans/{id}.

    Compares resolved paths rather than testing ``os.path.islink`` on the leaf, because a
    plain file reached *through* a symlinked parent is not itself a link and would pass
    that check.
    """
    try:
        resolved = os.path.realpath(path)
    except OSError:
        return False
    return resolved == real_root or resolved.startswith(real_root + os.sep)


def walk_dir(root: str) -> IngestResult:
    """Read a local folder (or a clone) into an IngestResult.

    Git work trees are enumerated with ``git ls-files``, so nested ignore rules are
    applied by git itself and a tracked file is never lost to a pattern that happens
    to match it. A non-git folder gets the same semantics from per-directory
    .gitignore rules. There is no file-count cap: the budget comes from available
    memory, and any shortfall is counted in files and declared as truncated.
    """
    if not os.path.isdir(root):
        raise IngestError(f"not a directory: {root}")
    real_root = os.path.realpath(root)
    budget = memory_budget_bytes()
    entries: List[tuple[str, int]] = []
    skipped: List[str] = []
    suppressed: List[str] = []
    reasons: Dict[str, int] = {}
    seen = 0

    git_paths = _git_tracked_files(root)
    if git_paths is not None:
        for raw_rel in git_paths:
            rel = raw_rel.replace("\\", "/")
            if not _is_candidate(rel):
                continue
            abs_path = os.path.join(root, rel)
            if not _within(real_root, abs_path) or not os.path.isfile(abs_path):
                continue  # escaping link, or a submodule gitlink
            try:
                size = os.path.getsize(abs_path)
            except OSError:
                continue
            entries.append((rel, size))
            seen += 1
    else:
        rules = _collect_ignore_rules(root)
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS)
            keep: List[str] = []
            for d in dirnames:
                abs_dir = os.path.join(dirpath, d)
                if not _within(real_root, abs_dir):
                    continue
                rel_dir = os.path.relpath(abs_dir, root).replace("\\", "/")
                if _ignored_by_rules(rules, rel_dir + "/"):
                    count = _count_files_under(abs_dir)
                    suppressed.append(_suppressed_note(rel_dir + "/", count))
                    seen += count
                    reasons["ignored_directory"] = reasons.get("ignored_directory", 0) + count
                    continue
                keep.append(d)
            dirnames[:] = keep
            for name in sorted(filenames):
                abs_path = os.path.join(dirpath, name)
                if not _within(real_root, abs_path):
                    continue
                rel = os.path.relpath(abs_path, root).replace("\\", "/")
                if not _is_candidate(rel):
                    continue
                try:
                    size = os.path.getsize(abs_path)
                except OSError:
                    continue
                entries.append((rel, size))
                seen += 1

    # Highest-signal, smallest files first: if the memory budget binds, a lockfile is
    # read before a README. Paths sort within a tier, so the subset is deterministic.
    entries.sort(key=lambda entry: (_priority_tier(entry[0]), entry[0]))

    files: Dict[str, str] = {}
    bytes_read = 0
    truncated = False
    selected: List[tuple[str, int]] = []
    selected_bytes = 0
    to_read = entries
    for index, (rel, size) in enumerate(entries):
        if selected_bytes + size > budget:
            truncated = True
            rest = entries[index:]
            reasons["memory_budget"] = reasons.get("memory_budget", 0) + len(rest)
            for rel_rest, _ in rest[:_MAX_SKIP_NOTES]:
                skipped.append(f"{rel_rest} (memory budget reached — not read)")
            if len(rest) > _MAX_SKIP_NOTES:
                skipped.append(
                    f"{len(rest) - _MAX_SKIP_NOTES} more files not read (memory budget)"
                )
            to_read = selected
            break
        selected.append((rel, size))
        selected_bytes += size

    # The budget was decided from sizes alone; reading is I/O-bound and independent
    # per file, so fan it out. Results are merged in sorted order, keeping the
    # ingested set and every count deterministic.
    with ThreadPoolExecutor(max_workers=_READ_WORKERS) as pool:
        loaded = list(pool.map(lambda entry: _load_one(root, entry[0], entry[1]), to_read))
    for (rel, _size), (text, status, raw_bytes) in zip(to_read, loaded):
        if status == "read" and text is not None:
            files[rel] = text
            bytes_read += raw_bytes
            continue
        if status == "binary":
            seen -= 1  # binary content is not a source file
            reasons["binary_content"] = reasons.get("binary_content", 0) + 1
            continue
        if status == "too_large":
            cap = _file_cap(rel)
            skipped.append(f"{rel} (exceeds {cap // 1024}KB file cap)")
            reasons["file_size_cap"] = reasons.get("file_size_cap", 0) + 1
            continue
        reasons["unreadable"] = reasons.get("unreadable", 0) + 1

    unexamined = max(seen - len(files), 0)
    return IngestResult(
        files=files,
        skipped=skipped,
        suppressed=suppressed,
        files_seen=seen,
        files_read=len(files),
        unexamined_files=unexamined,
        unexamined_by_reason=reasons,
        bytes_read=bytes_read,
        budget_bytes=budget,
        truncated=truncated,
        counted=True,
    )


_READ_CHUNK = 65536


def _read_entry_capped(zf: zipfile.ZipFile, info: zipfile.ZipInfo, cap: int) -> Optional[bytes]:
    """Read one zip entry, aborting the instant decompressed bytes exceed `cap`.

    Streams via ``zf.open()`` and counts real bytes as they're produced, rather
    than trusting ``info.file_size`` (the archive's own declared uncompressed
    size — attacker-controlled zip metadata) and then pulling the whole entry in
    one ``zf.read()`` call. The cap is enforced against what decompression
    actually produces, so it can't be bypassed by a size field that disagrees
    with the real content, and memory use during the read is bounded to one
    chunk at a time rather than the full entry at once.

    Returns None if the cap was exceeded (caller records it as skipped).
    """
    chunks: List[bytes] = []
    total = 0
    with zf.open(info) as fh:
        while True:
            chunk = fh.read(_READ_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > cap:
                return None
            chunks.append(chunk)
    return b"".join(chunks)


def _common_prefix(names: List[str]) -> str:
    """If every entry sits under one top-level folder (e.g. `repo-main/`), return it."""
    normed = [n.replace("\\", "/") for n in names]
    tops = {n.split("/", 1)[0] for n in normed if "/" in n}
    if len(tops) == 1 and all("/" in n for n in normed):
        return next(iter(tops)) + "/"
    return ""


def read_zip(data: bytes) -> IngestResult:
    """Read a zip archive's entries directly into a {path: content} map.

    Entries are read from the archive, never written to disk, so path traversal
    ("zip-slip") cannot escape anywhere — absolute / `..` names are still rejected
    first, before any ignore file is read, so a rejected entry cannot inject
    suppression patterns. Nested .gitignore files are scoped to their own archive
    directory, and every unread file is counted.
    """
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise IngestError(f"not a valid zip archive: {exc}") from exc

    files: Dict[str, str] = {}
    skipped: List[str] = []
    suppressed: List[str] = []
    reasons: Dict[str, int] = {}
    budget = memory_budget_bytes()
    seen = 0

    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        prefix = _common_prefix([i.filename for i in infos])

        def _rel(fname: str) -> str:
            rel = fname[len(prefix):] if prefix and fname.startswith(prefix) else fname
            return rel.replace("\\", "/")

        # Validate every name BEFORE reading any content, including .gitignore.
        valid: List[tuple[zipfile.ZipInfo, str]] = []
        for info in infos:
            name = info.filename
            if os.path.isabs(name) or ".." in name.replace("\\", "/").split("/"):
                skipped.append(f"{name} (unsafe path rejected)")
                continue
            rel = _rel(name)
            if rel:
                valid.append((info, rel))

        # Per-directory ignore rules, bound to the archive directory they came from.
        rules: List[_IgnoreRules] = []
        for info, rel in valid:
            if rel.rsplit("/", 1)[-1] != _IGNORE_SPEC_FILENAME:
                continue
            try:
                raw = _read_entry_capped(zf, info, _IGNORE_FILE_MAX_BYTES)
            except (RuntimeError, zipfile.BadZipFile):
                continue
            if raw is None:
                continue
            spec = _build_ignore_spec(raw.decode("utf-8", errors="ignore").splitlines())
            if spec is None:
                continue
            base = rel.rsplit("/", 1)[0] if "/" in rel else ""
            rules.append(_IgnoreRules(base, spec))
        rules.sort(key=lambda rule: rule.base.count("/") if rule.base else -1, reverse=True)

        ignored_counts: Dict[str, int] = {}
        candidates: List[tuple[str, int, zipfile.ZipInfo]] = []
        for info, rel in valid:
            # The repository's own rule is checked FIRST so a directory both
            # denylisted here and ignored by the project is reported as the project
            # excluded it, rather than vanishing silently.
            excluded = _zip_suppressed_prefix(rules, rel)
            if excluded is not None:
                ignored_counts[excluded] = ignored_counts.get(excluded, 0) + 1
                continue
            if not _is_candidate(rel):
                continue
            candidates.append((rel, info.file_size, info))

        for excluded_dir, count in sorted(ignored_counts.items()):
            suppressed.append(_suppressed_note(excluded_dir, count))
            reasons["ignored_directory"] = reasons.get("ignored_directory", 0) + count
            seen += count
        seen += len(candidates)

        candidates.sort(key=lambda entry: (_priority_tier(entry[0]), entry[0]))
        bytes_read = 0
        truncated = False
        for index, (rel, size, info) in enumerate(candidates):
            if bytes_read + size > budget:
                truncated = True
                rest = candidates[index:]
                reasons["memory_budget"] = reasons.get("memory_budget", 0) + len(rest)
                for rel_rest, _, _ in rest[:_MAX_SKIP_NOTES]:
                    skipped.append(f"{rel_rest} (memory budget reached — not read)")
                if len(rest) > _MAX_SKIP_NOTES:
                    skipped.append(
                        f"{len(rest) - _MAX_SKIP_NOTES} more files not read (memory budget)"
                    )
                break
            cap = _file_cap(rel)
            try:
                raw = _read_entry_capped(zf, info, cap)
            except (RuntimeError, zipfile.BadZipFile):
                skipped.append(f"{rel} (unreadable: encrypted or corrupt)")
                reasons["unreadable"] = reasons.get("unreadable", 0) + 1
                continue
            if raw is None:
                skipped.append(f"{rel} (exceeds {cap // 1024}KB file cap)")
                reasons["file_size_cap"] = reasons.get("file_size_cap", 0) + 1
                continue
            text = _decode(raw)
            if text is None:
                seen -= 1  # binary content is not a source file
                reasons["binary_content"] = reasons.get("binary_content", 0) + 1
                continue
            files[rel] = text
            bytes_read += len(raw)

    unexamined = max(seen - len(files), 0)
    return IngestResult(
        files=files,
        skipped=skipped,
        suppressed=suppressed,
        files_seen=seen,
        files_read=len(files),
        unexamined_files=unexamined,
        unexamined_by_reason=reasons,
        bytes_read=bytes_read,
        budget_bytes=budget,
        truncated=truncated,
        counted=True,
    )


def validate_clone_url(url: str) -> str:
    """Validate a clone URL: https only, public forge host only (SSRF guard)."""
    parsed = urlparse(url.strip())
    if parsed.scheme != "https":
        raise IngestError("only https:// repository URLs are allowed")
    if "@" in parsed.netloc:
        raise IngestError("credentials in the URL are not allowed")
    if parsed.hostname not in ALLOWED_CLONE_HOSTS:
        raise IngestError(
            f"host '{parsed.hostname}' not allowed; use github.com, gitlab.com, or bitbucket.org"
        )
    return url.strip()


def content_hash(files: Dict[str, str]) -> str:
    """Stable sha256 over the ingested file set (paths and contents).

    Identical input gives an identical hash, which is what makes freshness checkable:
    a re-scan is proven to be a NEW run by its new scan id and timestamp, while a
    matching hash proves the same snapshot was re-analyzed rather than served from a
    cache. Paths are sorted so dict/filesystem ordering can never change the result.
    """
    digest = hashlib.sha256()
    for path in sorted(files):
        digest.update(path.encode("utf-8", errors="replace"))
        digest.update(b"\x00")
        digest.update(files[path].encode("utf-8", errors="replace"))
        digest.update(b"\x00")
    return digest.hexdigest()


def head_sha(directory: str) -> Optional[str]:
    """The checked-out commit of a git working tree, or None if it isn't one.

    Best-effort by design: a zip upload or a non-git folder has no commit to report,
    and reporting nothing is correct there. Never invent a value.
    """
    try:
        proc = subprocess.run(
            ["git", "-C", directory, "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=_REV_PARSE_TIMEOUT_S,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    sha = proc.stdout.strip()
    return sha if proc.returncode == 0 and sha else None


def clone_repo(url: str) -> IngestResult:
    """Shallow-clone a public repo into a temp dir, read it, then clean up.

    Read-only: we clone and parse text. The repo's code is never executed.

    The SHA is read before cleanup so a scan can state exactly which commit it
    examined.
    """
    url = validate_clone_url(url)
    if shutil.which("git") is None:
        raise IngestError(
            "git is not installed; URL scans need it (local folders and zip uploads do not)"
        )
    tmp = tempfile.mkdtemp(prefix="slopscan-")
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "echo"}
    started = time.monotonic()
    try:
        try:
            proc = subprocess.run(
                # -c http.followRedirects=false: the host is already allowlisted above
                # (SSRF guard); don't let the allowlisted server's own HTTP redirect
                # send the clone somewhere else entirely.
                #
                # No --filter=blob:none: this scanner then reads every file, so the
                # partial clone saves nothing and adds a round trip per missing blob.
                # --depth 1 is the real saving. GIT_TERMINAL_PROMPT=0 stops a private
                # repository from sitting in a credential prompt until the timeout.
                [
                    "git", "-c", "http.followRedirects=false",
                    "clone", "--depth", "1", "--quiet", url, tmp,
                ],
                capture_output=True, text=True, timeout=CLONE_TIMEOUT_S, env=env,
            )
        except FileNotFoundError as exc:
            raise IngestError("git is not installed; URL scans need it") from exc
        if proc.returncode != 0:
            raise IngestError(f"git clone failed: {proc.stderr.strip()[:200]}")
        logger.info("cloned %s in %.1fs", url, time.monotonic() - started)
        result = walk_dir(tmp)
        result.resolved_sha = head_sha(tmp)
        return result
    except subprocess.TimeoutExpired as exc:
        raise IngestError(
            f"clone timed out after {CLONE_TIMEOUT_S}s — the repository may be large; "
            "raise SCAN_CLONE_TIMEOUT_S or scan a local copy"
        ) from exc
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

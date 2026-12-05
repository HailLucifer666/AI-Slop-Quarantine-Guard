"""Every replayed network fact the proof corpus runs against — all seven boundaries.

Accuracy is only meaningful against facts established independently of the code under
test. `app.scan.NETWORK_BOUNDARIES` names every place an analyzer leaves the process;
each one is replayed here from a recorded answer so CI is deterministic and offline.

The completeness rule is the point of this module. `run_scan` falls back to the LIVE
client for any boundary an override omits, so a partial replay dict is not "a bit less
accurate" — it is a scan that quietly reaches the network. `test_decision_corpus.py`
asserts `set(REPLAY_OVERRIDES) == set(NETWORK_BOUNDARIES)`, which is what stops a new
boundary shipping with no recorded fact.

Registry facts (SQG001/004/005/007) were checked against the live registry on the date
in `VERIFIED_ON`; the wheel surfaces (SQG011) come from wheel source trees committed
under `tests/fixtures/wheels/`, so a surface change is a reviewable diff rather than a
binary blob. Each wheel's exact bytes are pinned by a `.sha256` beside its directory.

Facts as verified on 2026-08-03:

* ``sqg-hallucinated-package-xyz789`` — HTTP 404 from pypi.org/pypi/<name>/json.
  Nothing by that name has ever been published, which is what makes SQG001 CERTAIN.
* ``requests`` — HTTP 200, license "Apache-2.0" (permissive).
* ``requests==2.19.0`` — OSV /v1/query returned 10 advisories, including
  GHSA-9hjg-9r4m-mvj7 (alias CVE-2024-47081, severity MODERATE, fixed in 2.32.4).
* ``requests==2.32.4`` — no advisories at that version.
* ``pyqt5`` — PyPI license field "GPL v3" (copyleft, distribution obligations).
* ``chardet`` — PyPI license "0BSD" (permissive).
"""

from __future__ import annotations

import hashlib
import io
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

from app.registries import Existence
from app.sdk_index import SurfaceUnavailable, WheelSurface, surface_from_wheel_bytes

VERIFIED_ON = "2026-08-03"
VERIFIED_ON_DATE = "2026-11-13"
# The action/OCI refs below were checked on this date. SQG010's claim is a PROVEN
# 404, so the date matters: when it goes stale, re-verify rather than assume.
VERIFIED_ON_REFS = "2026-12-04"

API_ROOT = Path(__file__).resolve().parents[1]
WHEELS_DIR = API_ROOT / "tests" / "fixtures" / "wheels"


# --- registry existence, advisories, licenses, first release ------------------------

# (ecosystem, normalized name) -> existence, as observed on VERIFIED_ON.
_EXISTENCE: Dict[tuple, Existence] = {
    ("pypi", "requests"): Existence.EXISTS,
    ("pypi", "chardet"): Existence.EXISTS,
    ("pypi", "pyqt5"): Existence.EXISTS,
    ("pypi", "sqg-hallucinated-package-xyz789"): Existence.MISSING,
    # Verified 2026-11-13 (live HTTP status): bleak 200, reqests 404.
    ("pypi", "bleak"): Existence.EXISTS,
    ("pypi", "reqests"): Existence.MISSING,
    # Synthetic fixture distributions. Their wheels are committed as SOURCE under
    # tests/fixtures/wheels/ and are what SQG011's surface replay reads, so "exists"
    # here means "exists in this corpus's closed world" — it asserts nothing about the
    # public PyPI index. Without these the registry replay answers UNKNOWN and SQG001
    # adds an unrelated advisory finding to every SQG011 fixture.
    ("pypi", "demo-sdk"): Existence.EXISTS,
    ("pypi", "open-sdk"): Existence.EXISTS,
    ("pypi", "broken-sdk"): Existence.EXISTS,
}

# (ecosystem, normalized name) -> first-release timestamp as observed on
# VERIFIED_ON_DATE (ISO, parsed with fromisoformat). An absent key returns None:
# "age unknown" — which keeps every SQG007 finding (fail-safe, ADR-025).
_CREATED: Dict[tuple, str] = {
    # bleak first upload, from the PyPI JSON `releases` timestamps (verified live).
    ("pypi", "bleak"): "2018-04-27T09:43:02",
}

# (ecosystem, name) -> license label, verbatim from the registry JSON.
_LICENSES: Dict[tuple, str] = {
    ("pypi", "requests"): "Apache-2.0",
    ("pypi", "chardet"): "0BSD",
    ("pypi", "pyqt5"): "GPL v3",
}

# One real OSV advisory for requests 2.19.0, trimmed to the fields the analyzer reads.
_REQUESTS_2_19_0_ADVISORIES: List[dict] = [
    {
        "id": "GHSA-9hjg-9r4m-mvj7",
        "aliases": ["CVE-2024-47081", "PYSEC-2026-1872"],
        "database_specific": {"severity": "MODERATE"},
        "affected": [
            {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.32.4"}]}]}
        ],
    },
]

# (ecosystem, name, version) -> advisories. An absent key means "no data" (None),
# which the analyzer must treat as inconclusive rather than clean.
_ADVISORIES: Dict[tuple, List[dict]] = {
    ("pypi", "requests", "2.19.0"): _REQUESTS_2_19_0_ADVISORIES,
    ("pypi", "requests", "2.32.4"): [],
    ("pypi", "chardet", "5.2.0"): [],
    ("pypi", "pyqt5", "5.15.10"): [],
}


def _normalize(name: str) -> str:
    """Lowercase and treat ``_``/``-`` alike.

    Deliberately NOT ``registries.normalize_pypi``: the keys above were recorded with
    this weaker rule, and switching normalization would silently change which recorded
    fact a fixture resolves to.
    """
    return name.lower().replace("_", "-")


async def replay_existence(ecosystem: str, name: str, _client=None) -> Existence:
    """Registry existence as observed on VERIFIED_ON.

    An unknown name returns UNKNOWN, not EXISTS: a fixture that forgot to record a fact
    must produce an inconclusive result, never a silently clean one.
    """
    return _EXISTENCE.get((ecosystem, _normalize(name)), Existence.UNKNOWN)


async def replay_osv_batch(pins, _client=None) -> Dict[tuple, Optional[List[dict]]]:
    """OSV advisories as observed on VERIFIED_ON; None for anything unrecorded."""
    return {
        pin: _ADVISORIES.get((pin[0], _normalize(pin[1]), pin[2]))
        for pin in pins
    }


async def replay_license(ecosystem: str, name: str, _client=None) -> Optional[str]:
    """Registry license label as observed on VERIFIED_ON; None when unrecorded."""
    return _LICENSES.get((ecosystem, _normalize(name)))


async def replay_created(ecosystem: str, name: str, _client=None):
    """Registry first-release date as observed on VERIFIED_ON_DATE; None when unrecorded.

    None means "age unknown", and the SQG007 gate treats unknown as keep-the-finding —
    the same honesty rule replay_existence applies to UNKNOWN existence.
    """
    from datetime import datetime

    raw = _CREATED.get((ecosystem, _normalize(name)))
    if raw is None:
        return None
    return datetime.fromisoformat(raw)


# --- SQG010: action refs and OCI tags ---------------------------------------------

# (owner, repo, ref) -> existence, as observed on VERIFIED_ON_REFS. A key that is
# absent answers UNKNOWN (refusal), never MISSING — an unrecorded ref is a fixture bug
# and must show up as "could not answer", not as a false accusation.
_ACTION_REFS: Dict[Tuple[str, str, str], Existence] = {
    # Synthetic names, so a 404 here cannot be confused with the real repository
    # `actions/checkout` (which exists) or a transient rename of a live project.
    ("acme", "sqg-missing-action", "v1"): Existence.MISSING,
    # Recorded as a 403 rate-limit: the same shape a real outage produces.
    ("acme", "sqg-rate-limited-action", "v1"): Existence.UNKNOWN,
    # A real, long-lived action at a real tag: the positive control. If the corpus
    # ever flags this, the replay itself is wrong.
    ("actions", "checkout", "v4"): Existence.EXISTS,
    # The mutation of `action-ref-missing` points at a second real action, so the
    # mutated fixture records a fact instead of raising "could not verify".
    ("actions", "setup-python", "v5"): Existence.EXISTS,
}

# (registry, repository, tag) -> existence, as observed on VERIFIED_ON_REFS. The
# repository is the value exactly as `parse_image` produced it, BEFORE the `library/`
# prefix the message adds — the boundary is called with the parsed tuple, so a key
# written with the prefix would never match and every image would read as UNKNOWN.
_OCI_TAGS: Dict[Tuple[str, str, str], Existence] = {
    ("docker.io", "sqg-missing-image", "9.9.9"): Existence.MISSING,
    # Docker Hub answered 5xx on the recorded date: UNKNOWN, never MISSING.
    ("docker.io", "sqg-outage-image", "1.0"): Existence.UNKNOWN,
    ("docker.io", "python", "3.12"): Existence.EXISTS,
}


async def replay_action_ref(owner: str, repo: str, ref: str, _client=None) -> Existence:
    """Does `owner/repo@ref` resolve? Recorded answer, UNKNOWN when unrecorded."""
    return _ACTION_REFS.get((owner, repo, ref), Existence.UNKNOWN)


async def replay_oci_tag(registry: str, repository: str, tag: str, _client=None) -> Existence:
    """Does `<registry>/<repository>:<tag>` exist? Recorded answer, UNKNOWN otherwise."""
    return _OCI_TAGS.get((registry, repository, tag), Existence.UNKNOWN)


# --- SQG011: wheel surfaces from committed sources --------------------------------
#
# A wheel source tree under `tests/fixtures/wheels/<dist>/<version>/` holds the exact
# members the wheel would contain, at their wheel-relative paths. It is text, so the
# surface a finding rests on can be read and diffed by a reviewer. The zip is built
# deterministically (sorted members, fixed timestamp, no compression) and its bytes are
# pinned in `<dist>/<version>.sha256`: editing a source file without regenerating the
# digest fails a test rather than quietly changing what SQG011 calls "declared".

# A zip timestamp and mode that do not depend on the filesystem or the clock. 1980-01-01
# is the earliest DOS-representable timestamp, which is what zipfile defaults to.
_FIXED_ZIP_DATE = (1980, 1, 1, 0, 0, 0)
_FIXED_ZIP_MODE = 0o644 << 16


def wheel_source_root(distribution: str, version: str) -> Path:
    return WHEELS_DIR / distribution / version


def wheel_sources(distribution: str, version: str) -> Dict[str, str]:
    """`{wheel-relative path: text}` for a recorded distribution version.

    Line endings are normalised to ``\\n`` EXPLICITLY. The pinned digest is taken over
    these bytes, so it must not depend on how git checked the tree out — `core.autocrlf`
    gives CRLF on Windows and LF on Linux — and it must not depend on `read_text`'s
    newline translation, which is an inherited default rather than a stated rule.
    Without this, the same commit would have two digests and the guard would fail on
    whichever platform did not produce the committed one.

    Raises FileNotFoundError when the version was never recorded — the caller turns
    that into ``SurfaceUnavailable``, which is a coverage issue and not a finding.
    """
    root = wheel_source_root(distribution, version)
    if not root.is_dir():
        raise FileNotFoundError(f"no recorded wheel sources at {root}")
    members: Dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            text = path.read_bytes().decode("utf-8")
            members[path.relative_to(root).as_posix()] = (
                text.replace("\r\n", "\n").replace("\r", "\n")
            )
    if not members:
        raise FileNotFoundError(f"recorded wheel source tree is empty: {root}")
    return members


def zip_deterministic(members: Dict[str, str]) -> bytes:
    """A zip whose bytes depend only on the member names and contents."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        for name in sorted(members):
            info = zipfile.ZipInfo(name, date_time=_FIXED_ZIP_DATE)
            info.compress_type = zipfile.ZIP_STORED
            info.external_attr = _FIXED_ZIP_MODE
            info.create_system = 0
            archive.writestr(info, members[name].encode("utf-8"))
    return buffer.getvalue()


def wheel_bytes(distribution: str, version: str) -> bytes:
    return zip_deterministic(wheel_sources(distribution, version))


def wheel_digest(distribution: str, version: str) -> str:
    return hashlib.sha256(wheel_bytes(distribution, version)).hexdigest()


def pinned_digest_path(distribution: str, version: str) -> Path:
    return WHEELS_DIR / distribution / f"{version}.sha256"


def pinned_digest(distribution: str, version: str) -> Optional[str]:
    """The committed digest, or None when the version was recorded without one."""
    path = pinned_digest_path(distribution, version)
    if not path.is_file():
        return None
    return path.read_text(encoding="utf-8").strip().split()[0].lower() or None


def recorded_wheels() -> List[Tuple[str, str]]:
    """Every (distribution, version) with committed sources. Derived, never hand-kept."""
    found: List[Tuple[str, str]] = []
    if not WHEELS_DIR.is_dir():
        return found
    for distribution_dir in sorted(p for p in WHEELS_DIR.iterdir() if p.is_dir()):
        for version_dir in sorted(p for p in distribution_dir.iterdir() if p.is_dir()):
            found.append((distribution_dir.name, version_dir.name))
    return found


async def replay_sdk_surface(
    distribution: str, version: str, _client=None
) -> Union[WheelSurface, SurfaceUnavailable]:
    """SQG011's boundary, answered from committed wheel sources.

    An unrecorded version is ``sqg011_version_not_on_pypi``: from the analyzer's point
    of view it genuinely cannot read that release, and the honest answer is a coverage
    issue rather than an invented surface.
    """
    try:
        data = wheel_bytes(distribution, version)
    except FileNotFoundError as exc:
        return SurfaceUnavailable("sqg011_version_not_on_pypi", str(exc))
    return surface_from_wheel_bytes(
        data,
        distribution,
        version,
        wheel_sha256=hashlib.sha256(data).hexdigest(),
    )


# --- the complete replay set -------------------------------------------------------

REPLAY_OVERRIDES = {
    "check_exists": replay_existence,
    "query_batch": replay_osv_batch,
    "fetch_license": replay_license,
    "created_fn": replay_created,
    "verify_action_ref": replay_action_ref,
    "verify_oci_tag": replay_oci_tag,
    "fetch_sdk_surface": replay_sdk_surface,
}


# --- regenerating the pinned digests ----------------------------------------------
#
# Run from `api/`:  python -m tests.replay_facts
# Deliberately a manual step: the digest changing is the signal that the declared
# surface changed, and that belongs in a review diff beside the source edit.


def write_pinned_digests() -> List[str]:
    written: List[str] = []
    for distribution, version in recorded_wheels():
        path = pinned_digest_path(distribution, version)
        path.write_text(wheel_digest(distribution, version) + "\n", encoding="utf-8")
        written.append(f"{distribution}=={version} -> {path.relative_to(WHEELS_DIR).as_posix()}")
    return written


if __name__ == "__main__":  # pragma: no cover - a maintenance command
    for line in write_pinned_digests():
        print(line)

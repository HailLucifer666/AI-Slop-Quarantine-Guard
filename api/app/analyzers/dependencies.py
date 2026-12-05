"""SQG001 — non-existent / hallucinated dependency detector (Phase 3).

The defensible core: for every dependency *newly added* in this PR's manifests,
ask the real registry whether it exists. A clean 404 from a reachable registry is
a CERTAIN, block-eligible finding. A registry we can't reach is downgraded to a
HIGH advisory — an outage must never block a PR.

Calibrated for zero false positives: only registry-checkable names from a real
manifest parse are queried (local/git/url/workspace/private-registry specs are
filtered upstream in manifests.py), and a dependency is only considered "new"
when an added line DECLARES it — not when the line merely mentions its name.
"""

import asyncio
import re
import tomllib
from typing import Awaitable, Callable, Dict, List, Optional

import httpx

from app import github_client
from app.diff import parse_diff
from app.manifests import (
    collect_workspace_names,
    extract_dependency_names,
    has_pip_extra_index,
    manifest_ecosystem,
    npmrc_private_scopes,
    package_json_local_keys,
    parse_cargo_manifest,
)
from app.registries import Existence, check_exists, normalize_pypi

from .base import Confidence, Evidence, Finding, Witness, report_coverage_issue
from .paths import in_test_path

RULE_ID = "SQG001"


def _added_lines_by_file(diff: str) -> dict[str, list[tuple[int, str]]]:
    """Group a diff's added lines into {file_path: [(line_number, content), ...]}."""
    grouped: dict[str, list[tuple[int, str]]] = {}
    for path, line, content in parse_diff(diff):
        grouped.setdefault(path, []).append((line, content))
    return grouped


# Keys whose TOML value is a list of dependency requirements. An array element is a
# declaration only inside these (or as a bare element line, see _declares): a bare
# `"name"` inside `[features] default = ["opencode-plugin"]` or a `keywords = [...]`
# array is not a dependency, and anchoring there would put a real finding on a line
# the PR never touched.
_TOML_DEP_ARRAY_KEYS = frozenset(
    {"dependencies", "dev-dependencies", "build-dependencies", "optional-dependencies",
     "dependency-groups", "requires"}
)

# A sub-table that declares ONE dependency: `[dependencies.foo]`, and the same under
# `[workspace.…]` or `[target.'cfg'.…]`. The body lines name `version`/`features`,
# never `foo`, so the header is the only anchor.
_TOML_DEP_SUBTABLE = re.compile(
    r"^\s*\[\s*(?:workspace\.|target\.[^\]]*\.)?(?:dev-|build-)?dependencies\."
    r"(?:\"(?P<dq>[^\"]+)\"|'(?P<sq>[^']+)'|(?P<bare>[A-Za-z0-9_-]+))\s*\]\s*$"
)

# `key = [` where key is NOT a dependency container — the array on this line belongs
# to something else, so its elements cannot declare a dependency.
_TOML_ASSIGNMENT = re.compile(
    r"^\s*(?:\"(?P<dq>[^\"]+)\"|'(?P<sq>[^']+)'|(?P<bare>[A-Za-z0-9_.-]+))\s*="
)


def _toml_array_element_allowed(line: str) -> bool:
    """False when this line's array belongs to a non-dependency key."""
    match = _TOML_ASSIGNMENT.match(line)
    if match is None:
        return True  # a bare array element lives on its own line
    key = match.group("dq") or match.group("sq") or match.group("bare") or ""
    return key.rsplit(".", 1)[-1] in _TOML_DEP_ARRAY_KEYS


def _declares(line: str, key: str, *, fmt: str = "toml") -> bool:
    """True when ``line`` DECLARES ``key`` as a dependency, rather than mentions it.

    Three grammars, because the manifests have three:

    * ``json`` — the key is quoted and followed by a colon, and may be anywhere on
      the line: a minified ``{"dependencies": {"helper": "1.0.0"}}`` declares
      mid-line. Demanding line start silently stopped every such dependency from
      being reported (caught by tests/test_dependencies.py, 2026-12-02).
    * ``requirements`` — the name may stand alone: ``sqg-pkg`` with no specifier is
      a valid requirement (caught by the proof corpus fixture
      ``hallucinated-dependency``, which went 1/1 -> 0/1 until this branch existed).
    * ``toml`` — a table key (dotted allowed: ``serde.workspace = true``), a
      ``[dependencies.foo]`` sub-table header, or a PEP 508 string inside a
      dependency ARRAY (``dependencies = ["requests==2"]``, a multi-line element
      with or without a trailing comma, and the last element before ``]``).
    """
    token = re.escape(key)
    if fmt == "json":
        return re.search(rf'(?:^\s*|[{{,]\s*)"{token}"\s*:', line) is not None
    if fmt == "requirements":
        return re.match(rf"""^\s*{token}(?=$|[\s\[\],;=<>~!@])""", line) is not None

    subtable = _TOML_DEP_SUBTABLE.match(line)
    if subtable is not None:
        return key in (subtable.group("dq"), subtable.group("sq"), subtable.group("bare"))

    if re.match(
        rf"""^\s*(?:"{token}"|'{token}'|{token})(?:\[[^\]]*\])?(?:\.[\w-]+)*\s*[=:]""", line
    ):
        return True

    if not _toml_array_element_allowed(line):
        return False
    # A PEP 508 requirement string inside a dependency array. Three shapes, all
    # required: "name==1.2" / "name[extra]>=1"; a complete element followed by , or ];
    # and a LAST element that is just the quoted name at end of line — which the
    # first version missed, silently dropping a real last-in-list dependency.
    return (
        re.search(
            # Concatenated, not an f-string: the character class needs a literal `}`.
            r"""["']""" + token
            + r"""(?:\[[^\]]*\])?(?:\s*[<>=!~@;]|["']\s*[,\]}])""",
            line,
        )
        is not None
        or re.match(rf"""^\s*["']{token}(?:\[[^\]]*\])?["']\s*(?:#.*)?$""", line) is not None
    )


def _manifest_format(path: str) -> str:
    """Which declaration grammar this manifest writes."""
    low = path.lower().replace("\\", "/")
    if low.endswith(".json"):
        return "json"
    base = low.rsplit("/", 1)[-1]
    if base.startswith("requirements") and base.endswith(".txt"):
        return "requirements"
    return "toml"


def _name_present(
    name: str,
    added: list[tuple[int, str]],
    *,
    local_key: Optional[str] = None,
    fmt: str = "toml",
) -> Optional[int]:
    """First added line that DECLARES this dependency, or None.

    Anchoring on a declaration rather than on a whole-token match: scan #42
    (anomalyco/opencode, 2026-12-02) anchored ``opencode-plugin`` onto
    ``ts = ["opencode-tui/ts", "opencode-plugin/ts"]`` — a ``[features]`` line
    that contains the name inside a string and declares nothing. The reported
    line number then pointed at a line the finding had nothing to do with, which
    is part of what made a false block look credible.
    """
    key = local_key or name
    for line, content in added:
        if _declares(content, key, fmt=fmt):
            return line
    return None


def _missing_finding(name: str, ecosystem: str, path: str, line: int, snippet: str) -> Finding:
    # The witness is the registry answer itself: a third party can re-request this URL
    # and see the same 404. Without it the finding would be an inference and could not
    # be PROVEN — which is exactly the scan #42 failure mode, in the other direction.
    from app.registries import _registry_url

    return Finding(
        category="dependency",
        confidence=Confidence.CERTAIN,
        block_eligible=True,
        file_path=path,
        line_start=line,
        line_end=line,
        message=f"Package '{name}' does not exist in {ecosystem} (404)",
        evidence=Evidence(snippet=snippet.strip()),
        tool=f"registry:{ecosystem}",
        rule_id=RULE_ID,
        context_engine="ast_or_manifest_parser",
        witness=Witness(
            kind="registry",
            authority=_registry_url(ecosystem, name) or f"{ecosystem}:{name}",
            observed="404",
        ),
        fix_suggestion=f"Remove '{name}' or correct the package name; it is not published on {ecosystem}.",
    )


def _unknown_finding(name: str, ecosystem: str, path: str, line: int, snippet: str) -> Finding:
    return Finding(
        category="dependency",
        confidence=Confidence.HIGH,
        block_eligible=False,
        file_path=path,
        line_start=line,
        line_end=line,
        message=f"Could not verify '{name}' against {ecosystem} (registry unreachable) — advisory only",
        evidence=Evidence(snippet=snippet.strip()),
        tool=f"registry:{ecosystem}",
        rule_id=RULE_ID,
    )


def _private_index_finding(name: str, ecosystem: str, path: str, line: int, snippet: str) -> Finding:
    """A public-registry 404 that ISN'T proof of a hallucinated package: this repo
    declares a private/custom index, so the name may be a real internal package the
    public registry has simply never heard of. Advisory only — never block on an
    absence we can't actually prove (G3)."""
    return Finding(
        category="dependency",
        confidence=Confidence.HIGH,
        block_eligible=False,
        file_path=path,
        line_start=line,
        line_end=line,
        message=(
            f"'{name}' was not found on the public {ecosystem} registry, but this project "
            f"declares a private/custom index — it may be a real internal package. Advisory only."
        ),
        evidence=Evidence(snippet=snippet.strip()),
        tool=f"registry:{ecosystem}",
        rule_id=RULE_ID,
    )


def _workspace_finding(name: str, ecosystem: str, path: str, line: int, snippet: str) -> Finding:
    """A public-registry 404 for a name THIS repo declares — a workspace-internal
    package the public registry has never heard of by design. Derived from the
    manifests' own ``name`` fields (scan mode: whole tree; PR mode: manifests the
    diff touches — an un-touched workspace package keeps its CERTAIN finding)."""
    return Finding(
        category="dependency",
        confidence=Confidence.HIGH,
        block_eligible=False,
        file_path=path,
        line_start=line,
        line_end=line,
        message=(
            f"'{name}' was not found on the public {ecosystem} registry, but a manifest "
            f"in this repo declares that name — likely a workspace-internal package. Advisory only."
        ),
        evidence=Evidence(snippet=snippet.strip()),
        tool=f"registry:{ecosystem}",
        rule_id=RULE_ID,
    )


def _fixture_path_finding(name: str, ecosystem: str, path: str, line: int, snippet: str) -> Finding:
    """A public-registry 404 inside a test/fixture path — intentional fixture
    material (scan #20: evals/triage-finding/fixtures carried a fake package on
    purpose). Surfaced as advisory, never blocked; a fake package in a fixture
    is exactly what the fixture exists to contain."""
    return Finding(
        category="dependency",
        confidence=Confidence.HIGH,
        block_eligible=False,
        file_path=path,
        line_start=line,
        line_end=line,
        message=(
            f"'{name}' was not found on the public {ecosystem} registry, but the "
            f"manifest lives in a test/fixture path — intentional test material. Advisory only."
        ),
        evidence=Evidence(snippet=snippet.strip()),
        tool=f"registry:{ecosystem}",
        rule_id=RULE_ID,
    )


async def check_dependencies(diff: str, repo_context: dict) -> List[Finding]:
    """Flag hallucinated dependencies added in this PR.

    repo_context keys:
        repo, head_sha, token   — used to fetch full manifest content.
        fetch_file (optional)   — async (path) -> content|None, for injection/tests.
        check_exists (optional) — async (ecosystem, name, client) -> Existence.
    """
    added_by_file = repo_context.get("added_by_file")
    if added_by_file is None:
        added_by_file = _added_lines_by_file(diff)

    repo = repo_context.get("repo", "")
    head_sha = repo_context.get("head_sha", "")
    token = repo_context.get("token", "")

    fetch_file: Callable[[str], Awaitable[Optional[str]]] = repo_context.get(
        "fetch_file",
        lambda path: github_client.fetch_file_content(repo, path, head_sha, token),
    )
    exists_fn = repo_context.get("check_exists", check_exists)

    findings: List[Finding] = []
    # `.npmrc` files are scoped to the directory they live in. A monorepo commonly
    # keeps a private-scope mapping in web/.npmrc, not at the root; checking only the
    # root turned that scope's packages into CERTAIN "does not exist" findings.
    npmrc_by_dir: Dict[str, set[str]] = {}
    async with httpx.AsyncClient(timeout=10) as client:
        # Pass 1: fetch every manifest once and collect the names this repo itself
        # declares — a public-registry 404 for one of them is a workspace-internal
        # package, not a hallucination. PR mode has no repo tree, so the set comes
        # from the manifests this diff touches; anything else stays CERTAIN.
        manifest_contents: Dict[str, str] = {}
        for path in added_by_file:
            if manifest_ecosystem(path) is None:
                continue
            content = await fetch_file(path)
            if content:
                manifest_contents[path] = content
        declared_all: Dict[str, set[str]] = dict(repo_context.get("workspace_names") or {})
        for eco, names in collect_workspace_names(manifest_contents).items():
            declared_all.setdefault(eco, set()).update(names)
        # PyPI normalizes names (PEP 503: case, [-_.] runs) on the registry side, so
        # the membership test must too: a repo declaring `my_lib` while depending on
        # `my-lib` is the repo's own package either way (review finding, 2026-11-12).
        declared_needles = {
            eco: {normalize_pypi(n) for n in names} if eco == "pypi" else names
            for eco, names in declared_all.items()
        }

        async def _private_scopes_for(manifest_path: str) -> set[str]:
            directory = manifest_path.rsplit("/", 1)[0] if "/" in manifest_path else ""
            if directory in npmrc_by_dir:
                return npmrc_by_dir[directory]
            scopes: set[str] = set()
            parts = directory.split("/") if directory else []
            # Every ancestor directory from the manifest's own up to the repository
            # root, closest first; later (higher) files can only add scopes.
            #
            # This is WIDER than npm, deliberately. npm reads the project .npmrc at the
            # nearest package root, so a repo root .npmrc does not literally apply to a
            # nested package that is not a workspace. We apply it anyway: the cost of
            # being narrow is a false CERTAIN block on a private package, and this
            # product must never block on an absence it cannot prove. The cost of being
            # wide is a real hallucination reported as a HIGH advisory instead of a
            # block - a missed block, which is the side this analyzer is calibrated to
            # err on. A sibling's .npmrc is still excluded: it is not on npm's lookup
            # path at any depth, so including it would buy nothing and cost the same.
            #
            # Cost to know about: this is one sequential fetch per ancestor per
            # distinct directory (cached per directory within a scan).
            for depth in range(len(parts), -1, -1):
                candidate = "/".join(parts[:depth] + [".npmrc"])
                content = await fetch_file(candidate)
                if content:
                    scopes |= npmrc_private_scopes(content)
            npmrc_by_dir[directory] = scopes
            return scopes

        cargo_root_by_dir: Dict[str, Optional[str]] = {}

        async def _workspace_root_for(manifest_path: str) -> Optional[str]:
            """The nearest ancestor manifest that declares ``[workspace]``, or None.

            A cargo workspace root is NOT always the repository root: opencode's
            lives at ``packages/cli-rs/Cargo.toml``, and scanning for a root
            ``Cargo.toml`` found nothing — which is why every member's inherited
            dependency was read as a published crate that 404s (scan #42).
            Nearest-ancestor-first, cached per directory within a scan.
            """
            normalized = manifest_path.replace("\\", "/")
            directory = normalized.rsplit("/", 1)[0] if "/" in normalized else ""
            if directory in cargo_root_by_dir:
                return cargo_root_by_dir[directory]
            parts = directory.split("/") if directory else []
            found: Optional[str] = None
            for depth in range(len(parts), -1, -1):
                candidate = "/".join(parts[:depth] + ["Cargo.toml"])
                candidate_content = await fetch_file(candidate)
                if not candidate_content:
                    continue
                try:
                    parsed = tomllib.loads(candidate_content)
                except tomllib.TOMLDecodeError:
                    continue
                if isinstance(parsed, dict) and isinstance(parsed.get("workspace"), dict):
                    found = candidate_content
                    break
            cargo_root_by_dir[directory] = found
            return found

        for path, added in added_by_file.items():
            ecosystem = manifest_ecosystem(path)
            if ecosystem is None:
                continue

            content = manifest_contents.get(path)
            if not content:
                continue  # can't parse → stay silent (protects zero-FP bar)

            # A repo-declared private index means a public-registry 404 is NOT proof
            # of a hallucinated package (see manifests.has_pip_extra_index/
            # npmrc_private_scopes) — never block on an absence we can't prove (G3).
            pip_private = ecosystem == "pypi" and has_pip_extra_index(content)
            npmrc_scopes = (
                await _private_scopes_for(path) if ecosystem == "npm" else set()
            )

            seen: set[str] = set()
            to_check: list[tuple[str, int, str]] = []
            local_keys: Dict[str, str] = {}
            if path.replace("\\", "/").rsplit("/", 1)[-1] == "Cargo.toml":
                # Structural parse, dependency tables only — a workspace member's
                # `foo.workspace = true` inherits its source from the workspace root,
                # so that root is the only place that can say whether `foo` is a
                # published crate or a sibling path. Scan #42 (2026-12-02): all four
                # of its false CERTAIN blocks were workspace members read as
                # hallucinated packages, two of them anchored on a `[features]` line.
                root_content = await _workspace_root_for(path)
                cargo = parse_cargo_manifest(content, workspace_root=root_content)
                dep_names = [dep.name for dep in cargo.dependencies]
                local_keys = {dep.name: dep.local_key for dep in cargo.dependencies}
                if cargo.unresolved_inherited:
                    report_coverage_issue(
                        repo_context, "workspace_inheritance_unresolved",
                        f"{len(cargo.unresolved_inherited)} workspace-inherited "
                        f"dependenc{'y' if len(cargo.unresolved_inherited) == 1 else 'ies'} "
                        f"in {path} could not be resolved against a workspace root, so "
                        f"no claim is made about them: "
                        + ", ".join(sorted(cargo.unresolved_inherited)),
                        (path,),
                    )
            else:
                dep_names = extract_dependency_names(path, content)
                if ecosystem == "npm":
                    # `"ts-next": "npm:typescript-next@1"` — the registry answers
                    # for the target, the file writes the alias. The anchor is
                    # always the written key.
                    local_keys = package_json_local_keys(content)

            for name in dep_names:
                if name in seen:
                    continue
                line = _name_present(
                    name,
                    added,
                    local_key=local_keys.get(name),
                    fmt=_manifest_format(path),
                )
                if line is None:
                    continue  # declared but not touched in this PR
                seen.add(name)
                snippet = next(c for ln, c in added if ln == line)
                to_check.append((name, line, snippet))

            sem = asyncio.Semaphore(16)

            async def _check_one(pkg_name: str):
                async with sem:
                    return await exists_fn(ecosystem, pkg_name, client)

            results = await asyncio.gather(*(_check_one(n) for n, _, _ in to_check))
            for (name, line, snippet), result in zip(to_check, results):
                if result is Existence.MISSING:
                    # Downgrade ladder, most-specific intent signal first — every rung
                    # is derived (shared path classifier / manifest name fields /
                    # declared private index), never a hand-kept list (gate D). A
                    # clean 404 on a public path with none of these stays CERTAIN.
                    if in_test_path(path):
                        findings.append(_fixture_path_finding(name, ecosystem, path, line, snippet))
                    else:
                        needle = normalize_pypi(name) if ecosystem == "pypi" else name
                        if needle in declared_needles.get(ecosystem, set()):
                            findings.append(_workspace_finding(name, ecosystem, path, line, snippet))
                        else:
                            is_private = pip_private or (
                                ecosystem == "npm"
                                and npmrc_scopes
                                and any(name.startswith(f"{scope}/") for scope in npmrc_scopes)
                            )
                            if is_private:
                                findings.append(_private_index_finding(name, ecosystem, path, line, snippet))
                            else:
                                findings.append(_missing_finding(name, ecosystem, path, line, snippet))
                elif result is Existence.UNKNOWN:
                    findings.append(_unknown_finding(name, ecosystem, path, line, snippet))

    return findings

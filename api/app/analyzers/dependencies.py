"""SQG001 — non-existent / hallucinated dependency detector (Phase 3).

The defensible core: for every dependency *newly added* in this PR's manifests,
ask the real registry whether it exists. A clean 404 from a reachable registry is
a CERTAIN, block-eligible finding. A registry we can't reach is downgraded to a
HIGH advisory — an outage must never block a PR.

Calibrated for zero false positives: only registry-checkable names from a real
manifest parse are queried (local/git/url/workspace specs are filtered upstream
in manifests.py), and a dependency is only considered "new" when its name appears
on an added diff line.
"""

import asyncio
import re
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
)
from app.registries import Existence, check_exists, normalize_pypi

from .base import Confidence, Evidence, Finding
from .paths import in_test_path

RULE_ID = "SQG001"


def _added_lines_by_file(diff: str) -> dict[str, list[tuple[int, str]]]:
    """Group a diff's added lines into {file_path: [(line_number, content), ...]}."""
    grouped: dict[str, list[tuple[int, str]]] = {}
    for path, line, content in parse_diff(diff):
        grouped.setdefault(path, []).append((line, content))
    return grouped


def _name_present(name: str, added: list[tuple[int, str]]) -> Optional[int]:
    """Return the first added line number where `name` appears as a whole token."""
    pattern = re.compile(rf"(?<![\w@/.-]){re.escape(name)}(?![\w.-])")
    for line, content in added:
        if pattern.search(content):
            return line
    return None


def _missing_finding(name: str, ecosystem: str, path: str, line: int, snippet: str) -> Finding:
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
            for name in extract_dependency_names(path, content):
                if name in seen:
                    continue
                line = _name_present(name, added)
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

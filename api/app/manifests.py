"""Parse dependency manifests into the set of declared package names (Phase 3, SQG001).

Real parsers (stdlib ``tomllib`` + ``json``). Each returns only the *names* of
declared dependencies, with local / git / url / workspace references already
filtered out — those can never be checked against a public registry and flagging
them would be a false positive.
"""

import json
import re
import tomllib
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from app.pinned import (
    ManifestPins,
    parse_build_gradle,
    parse_composer_lock,
    parse_csproj,
    parse_gemfile_lock,
    parse_go_mod,
    parse_packages_lock_json,
    parse_pom_xml,
)
from app.analyzers.paths import in_test_path  # noqa: E402 — shared classifier; paths imports nothing, no cycle
from app.registries import normalize_pypi

# Map a manifest basename to the ecosystem whose registry should answer for it.
#
# This map drives SQG001 (existence) and SQG005 (license), both of which query a public
# registry by name. A basename only belongs here once `registries._registry_url` and
# `licenses._SUPPORTED` can actually answer for that ecosystem — otherwise SQG001 reports
# every dependency as "registry unreachable", which is a false statement about why we
# don't know. Ecosystems we can read *versions* from but not yet query by name live in
# VERSIONED_MANIFEST_ECOSYSTEM below.
MANIFEST_ECOSYSTEM: Dict[str, str] = {
    "requirements.txt": "pypi",
    "pyproject.toml": "pypi",
    "package.json": "npm",
    "Cargo.toml": "crates",
}

# A version spec that points at a local path, VCS, or URL — never registry-checkable.
_NON_REGISTRY_PREFIXES = (
    "file:", "link:", "workspace:", "portal:", "git+", "git:", "github:",
    "http:", "https:", "/", "./", "../",
)

# PEP 508 / requirements name token (stops at the first version/marker char).
_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")


def manifest_ecosystem(filename: str) -> str | None:
    """Return the registry ecosystem for a manifest path, or None if unsupported."""
    base = filename.rsplit("/", 1)[-1]
    return MANIFEST_ECOSYSTEM.get(base)


def _is_non_registry(spec: str) -> bool:
    spec = spec.strip().strip('"').strip("'")
    if " @ " in spec:  # PEP 508 direct reference, e.g. "name @ https://..." — never a registry lookup
        return True
    return any(spec.startswith(p) for p in _NON_REGISTRY_PREFIXES)


# A `scheme:` prefix on a version spec. Plain ranges and dist-tags ("^1.2.3", "latest",
# "*") have none. `npm:` is the one scheme that still names a registry package — under
# a different local name — so it is resolved rather than skipped.
_SPEC_SCHEME = re.compile(r"^([a-z][a-z0-9+.-]*):", re.IGNORECASE)
# `npm:<target>[@<range>]`, where <target> may be scoped (`@scope/name`).
_NPM_ALIAS_SPEC = re.compile(r"^npm:((?:@[^/@]+/)?[^@]+)(?:@(.+))?$", re.IGNORECASE)


def _registry_dep(name: str, spec: str) -> Optional[Tuple[str, str]]:
    """The (registry name, declared version/range) a dependency resolves to, or
    None when we cannot know it.

    Scan #38 (firecrawl, 2026-11-27): `"typescript-7": "npm:typescript@7.0.2"` was
    reported as `Package 'typescript-7' does not exist in npm (404)` — CERTAIN and
    block-eligible — because the local alias *label* was sent to the registry as if it
    were a package name. An `npm:` alias installs the target package under a different
    local name, so the label 404s by design; asking about it invents a hallucinated
    dependency out of a legitimate alias, and the gate would block the PR. Resolving to
    the target fixes typosquat too (SQG007 reads the same name set): a look-alike alias
    *target* is still caught, while a look-alike alias *label* is not a package at all.

    Any other `scheme:` spec reaching here is one we cannot interpret — the
    file:/git:/workspace:/portal:/url forms are filtered before this. Returning a
    result would turn "I do not understand this spec" into "this package does not
    exist", the same confident false claim in a different dress (gate E, kee class
    4d). Hence None: an unreadable spec produces no claim, never a guess.

    CR-HARDENING Phase 1 (2026-11-29): the resolved VALUE is the target's declared
    version/range, not the raw `npm:` expression. Storing the raw expression as the
    version dropped the pin at SQG004's exact-semver filter, so an advisory-bearing
    alias never reached OSV (probed end to end in test_scan.py). The declared range
    is returned as-is — exact pins flow to SQG004, ranges stay unresolved rather
    than inventing an installed version, and a bare `npm:target` yields "" (a name
    we can check, no version claim).
    """
    m = _SPEC_SCHEME.match(spec)
    if m is None:
        return name, spec
    if m.group(1).lower() == "npm":
        alias = _NPM_ALIAS_SPEC.match(spec)
        if alias is None:
            return None
        return alias.group(1), alias.group(2) or ""
    return None


def parse_requirements_txt(content: str) -> List[str]:
    """Extract package names from a requirements.txt (skips options, comments, VCS/url refs)."""
    names: List[str] = []
    for raw in content.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-") or _is_non_registry(line) or "/" in line:
            continue
        m = _NAME_RE.match(line)
        if m:
            names.append(m.group(1))
    return names


def parse_pyproject_toml(content: str) -> List[str]:
    """Extract package names from [project].dependencies and [tool.poetry.dependencies]."""
    data = tomllib.loads(content)
    names: List[str] = []

    for dep in data.get("project", {}).get("dependencies", []):
        if isinstance(dep, str) and not _is_non_registry(dep):
            m = _NAME_RE.match(dep.strip())
            if m:
                names.append(m.group(1))

    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    for name, spec in poetry.items():
        if name.lower() == "python":
            continue
        # Table specs with path/git/url keys are local/VCS → not registry-checkable.
        if isinstance(spec, dict) and any(k in spec for k in ("path", "git", "url")):
            continue
        names.append(name)

    return names


def _package_json_entries(content: str) -> List[Tuple[str, str, str]]:
    """[(registry name, the key this file writes, version)] across dependency sections.

    The two names differ for an ``npm:`` alias (``"ts-next": "npm:typescript-next@1"``):
    the registry answers for ``typescript-next``, the file writes ``ts-next``. A line
    anchor must use the written key and a registry query must use the target — one
    function so the two views cannot drift.
    """
    data = json.loads(content)
    sections = (
        "dependencies", "devDependencies",
        "optionalDependencies", "peerDependencies",
    )
    entries: List[Tuple[str, str, str]] = []
    for section in sections:
        block = data.get(section)
        if isinstance(block, dict):
            for name, version in block.items():
                if not isinstance(version, str) or _is_non_registry(version):
                    continue
                resolved = _registry_dep(name, version)
                if resolved is None:
                    continue  # a spec form we cannot resolve — never guess a name
                entries.append((resolved[0], name, resolved[1]))
    return entries


def parse_package_json(content: str) -> Dict[str, str]:
    """Extract {registry name: version} across all dependency sections."""
    return {registry: version for registry, _local, version in _package_json_entries(content)}


def package_json_local_keys(content: str) -> Dict[str, str]:
    """{registry name: the key this package.json writes} — the anchor for SQG001."""
    return {registry: local for registry, local, _version in _package_json_entries(content)}


# The dependency tables cargo actually installs from. `[features]`, `[patch]` and
# `[replace]` are deliberately absent: a feature maps a NAME to other flags
# (`ts = ["opencode-plugin/ts"]` enables a feature, it declares no dependency),
# and patch/replace name override SOURCES. Reading any of them as dependencies is
# what made scan #42 (anomalyco/opencode, 2026-12-02) call the repo's own crates
# "hallucinated packages" — twice with the finding anchored on a `[features]` line.
_CARGO_DEP_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")


@dataclass(frozen=True)
class CargoDependency:
    """One dependency a Cargo manifest installs from a registry (or inherits).

    ``name`` is the name the REGISTRY answers for. ``package = "other"`` renames a
    dependency locally, and the registry has never heard of the local alias — the
    same trap npm's ``npm:`` alias carried (scan #38).

    ``local_key`` is the key THIS file writes, which is the only correct anchor for
    a line number: the registry name may appear elsewhere in the file (inside a
    feature value, a comment) where it declares nothing.
    """
    name: str
    local_key: str
    version: str
    section: str


@dataclass(frozen=True)
class CargoManifest:
    """Parsed Cargo dependencies plus what could not be resolved.

    ``unresolved_inherited`` names dependencies declared ``workspace = true`` whose
    real spec lives in a workspace root this parse could not see. They are NOT
    guessed at: the caller turns each into a coverage gap (Kee class 4d — refuse
    the unreadable, never skip it silently).
    """
    dependencies: List[CargoDependency]
    unresolved_inherited: List[str]


def _cargo_dep_tables(data: dict) -> List[tuple[str, dict]]:
    """Every dependency table in the file, in a stable order."""
    tables: List[tuple[str, dict]] = []
    for section in _CARGO_DEP_SECTIONS:
        block = data.get(section)
        if isinstance(block, dict):
            tables.append((section, block))
    workspace = data.get("workspace")
    if isinstance(workspace, dict):
        block = workspace.get("dependencies")
        if isinstance(block, dict):
            tables.append(("workspace.dependencies", block))
    target = data.get("target")
    if isinstance(target, dict):
        for cfg, sub in target.items():
            if not isinstance(sub, dict):
                continue
            for section in _CARGO_DEP_SECTIONS:
                block = sub.get(section)
                if isinstance(block, dict):
                    tables.append((f"target.{cfg}.{section}", block))
    return tables


def _resolve_cargo_spec(name: str, spec: object, section: str) -> Optional[CargoDependency]:
    """One dependency table entry → the registry-checkable dependency it declares.

    Returns None only for forms a public registry cannot answer for: a table with
    ``path``, ``git`` or ``url`` (local or VCS source), or a ``registry`` naming
    something other than cargo's ``crates-io`` (a named registry may be private, so a
    public 404 would prove nothing about it).

    A table with no ``version`` key (``foo = { features = [] }``) IS returned, with an
    empty version: the NAME is still a real registry question, and the caller checks
    existence, not the version. An empty version is not a guess — it is the absence of
    a claim about which version.
    """
    if not isinstance(spec, dict):
        return CargoDependency(name=name, local_key=name, version=str(spec), section=section)
    if any(k in spec for k in ("path", "git", "url")):
        return None
    registry = spec.get("registry")
    if registry is not None and registry != "crates-io":
        # A named registry may be private, so a public 404 would prove nothing.
        # `crates-io` is cargo's own name for the DEFAULT public registry, so a 404
        # there IS meaningful and is checked.
        return None
    target = spec.get("package")
    registry_name = target if isinstance(target, str) and target.strip() else name
    return CargoDependency(
        name=registry_name,
        local_key=name,
        version=str(spec.get("version", "")),
        section=section,
    )


def parse_cargo_manifest(content: str, *, workspace_root: Optional[str] = None) -> CargoManifest:
    """Parse a Cargo.toml into dependencies and explicit non-resolutions.

    ``workspace_root`` is the repository's root Cargo.toml content, when the caller
    has it. ``foo = { workspace = true }`` inherits its version AND its source from
    the root's ``[workspace.dependencies]``, so the member file alone cannot say
    whether ``foo`` is a published crate or a sibling path — resolving it is the
    difference between a real check and a false accusation.
    """
    data = tomllib.loads(content)

    root_declared: set[str] = set()
    root_deps: Dict[str, CargoDependency] = {}
    if workspace_root is not None:
        try:
            root_data = tomllib.loads(workspace_root)
        except tomllib.TOMLDecodeError:
            root_data = {}
        root_workspace = root_data.get("workspace") if isinstance(root_data, dict) else None
        root_block = root_workspace.get("dependencies") if isinstance(root_workspace, dict) else None
        if isinstance(root_block, dict):
            root_declared = set(root_block)
            for key, spec in root_block.items():
                resolved = _resolve_cargo_spec(key, spec, "workspace.dependencies")
                if resolved is not None:
                    root_deps[key] = resolved

    dependencies: List[CargoDependency] = []
    unresolved: List[str] = []
    for section, block in _cargo_dep_tables(data):
        for name, spec in block.items():
            if isinstance(spec, dict) and spec.get("workspace") is True:
                if name in root_declared:
                    # The root owns the real spec. A root entry with path/git/
                    # registry resolves to None and is a workspace member or a
                    # private source — correctly absent from the claim set.
                    inherited = root_deps.get(name)
                    if inherited is not None:
                        # Keep the MEMBER's key: that is the line this file writes,
                        # and therefore the only honest anchor (a member may rename).
                        dependencies.append(
                            CargoDependency(
                                name=inherited.name,
                                local_key=name,
                                version=inherited.version,
                                section=inherited.section,
                            )
                        )
                else:
                    # No root seen, or the root does not declare it: the real spec
                    # is unreadable from here. Refuse (coverage gap), never guess.
                    unresolved.append(name)
                continue
            resolved = _resolve_cargo_spec(name, spec, section)
            if resolved is not None:
                dependencies.append(resolved)
    return CargoManifest(dependencies=dependencies, unresolved_inherited=unresolved)


def parse_cargo_toml(content: str) -> Dict[str, str]:
    """Extract {crate: version} from Cargo dependency tables.

    The simple name→version view behind ``extract_dependency_names`` (used by
    ``manifest_parse_error``'s validation and by the tests). SQG001 does NOT use it
    for Cargo — it calls ``parse_cargo_manifest`` directly, which can resolve
    ``workspace = true`` against the workspace root.

    Inherited dependencies are absent here: their real spec is in another file, and a
    version this file does not state would be an invention. See
    ``parse_cargo_manifest`` for the full picture.
    """
    manifest = parse_cargo_manifest(content)
    return {dep.name: dep.version for dep in manifest.dependencies}


# pip directive that declares a non-public package index. Lives as its own line
# in requirements.txt (`--extra-index-url https://...` / `--index-url https://...`
# / their `-i`/`-e` short forms — note `-e` here is pip's *editable install* flag,
# unrelated to `--extra-index-url`'s short form `-i`). A hit means SOME dependency
# in this specific file may resolve from a private index the public registry has
# never heard of — existence-checking against the public registry alone would
# false-block a real package, so callers downgrade MISSING to advisory for this
# file rather than treating it as a proven fact.
_PIP_INDEX_DIRECTIVE = re.compile(r"^\s*(?:--extra-index-url|--index-url|-i)\b", re.IGNORECASE)


def has_pip_extra_index(content: str) -> bool:
    """True if a requirements.txt declares a custom package index."""
    return any(_PIP_INDEX_DIRECTIVE.match(line) for line in content.splitlines())


# .npmrc scope→registry override, e.g. "@myorg:registry=https://npm.myorg.com".
# Declaring this tells npm that names under "@myorg/*" resolve from that registry,
# not the public one — the same false-block risk as the pip case above, but
# precisely scoped to the declared scope(s) rather than the whole ecosystem.
_NPMRC_SCOPE_RE = re.compile(r"^\s*(@[a-z0-9][a-z0-9._-]*):registry\s*=", re.IGNORECASE | re.MULTILINE)


def npmrc_private_scopes(content: str) -> set[str]:
    """Scopes (e.g. {"@myorg"}) an .npmrc redirects to a non-public registry."""
    return {m.group(1) for m in _NPMRC_SCOPE_RE.finditer(content)}


def collect_workspace_names(files: Dict[str, str]) -> Dict[str, set[str]]:
    """Names this repository itself declares as packages, per ecosystem.

    Why this exists: a public-registry 404 for a name the repo declares is a
    workspace-internal package (npm workspaces / monorepo tooling), not a
    hallucinated dependency — SQG001 must never block on it (derived from the
    manifests' own ``name`` fields, never a hand-kept list).

    Returns ``{"npm": {...}, "pypi": {...}}`` — the registry answers per
    ecosystem, so the downgrade must too: an npm-declared ``helper`` says
    nothing about a PyPI package named ``helper`` (review finding, 2026-11-12).

    Manifests under test/fixture paths are skipped: a fixture package.json
    declaring an unpublished name must not legitimize a production-path 404 of
    that name — the fixture rung (the path itself) already carries that case.
    PyPI names are stored PEP 503-normalized (``normalize_pypi``), because the
    registry normalizes and both spellings of the repo's own name are common.

    Coverage is ``package.json`` → npm, ``pyproject.toml`` → pypi and
    ``Cargo.toml`` → crates. Cargo was the omission that let scan #42 report
    ``opencode-util``, ``opencode-api-types`` and ``opencode-plugin`` — three
    crates declared by the repository's own ``[package].name`` — as packages that
    do not exist. ``[tool.poetry].name`` is read for the same reason as
    ``[project].name``: a Poetry project that declares its own name is not a
    hallucinated dependency of itself. ``workspaces``/``packages`` globs are not
    parsed: a glob can only point at directories that themselves carry a manifest,
    and those manifests' names are already collected here.

    Malformed files are skipped: collection is best-effort and one broken
    manifest must not void the set (the registry check answers per-name anyway).
    Whole-repo scans pass the full ingested tree; PR mode passes only the
    manifests the diff touches, so an un-touched workspace package keeps its
    CERTAIN finding (fail-safe: absent evidence never downgrades).
    """
    declared: Dict[str, set[str]] = {}
    for path, content in files.items():
        normalized_path = path.replace("\\", "/")
        if in_test_path(normalized_path):
            continue  # fixture-declared names never legitimize a production-path 404
        base = normalized_path.rsplit("/", 1)[-1]
        if base == "package.json":
            ecosystem = "npm"
            try:
                data = json.loads(content)
            except ValueError:
                continue
            if isinstance(data, dict):
                name = data.get("name")
                if isinstance(name, str) and name.strip():
                    declared.setdefault(ecosystem, set()).add(name)
        elif base == "pyproject.toml":
            ecosystem = "pypi"
            try:
                data = tomllib.loads(content)
            except tomllib.TOMLDecodeError:
                continue
            if not isinstance(data, dict):
                continue
            project = data.get("project")
            name = project.get("name") if isinstance(project, dict) else None
            if not (isinstance(name, str) and name.strip()):
                # `tool` and `tool.poetry` are TOML-ordinary keys: either can legally be
                # a string or an array, and `.get` on a string raises. This function is
                # documented as skipping malformed files, and it runs outside any try in
                # run_scan — an AttributeError here crashed the whole scan.
                tool = data.get("tool")
                poetry = tool.get("poetry") if isinstance(tool, dict) else None
                name = poetry.get("name") if isinstance(poetry, dict) else None
            if isinstance(name, str) and name.strip():
                declared.setdefault(ecosystem, set()).add(normalize_pypi(name))
        elif base == "Cargo.toml":
            # A workspace member declares its own crate name here; the registry has
            # never heard of it, and that is not a hallucination (scan #42).
            try:
                data = tomllib.loads(content)
            except tomllib.TOMLDecodeError:
                continue
            package = data.get("package") if isinstance(data, dict) else None
            name = package.get("name") if isinstance(package, dict) else None
            if isinstance(name, str) and name.strip():
                declared.setdefault("crates", set()).add(name)
    return declared


def extract_dependency_names(filename: str, content: str) -> List[str]:
    """Dispatch to the right parser by filename; return registry-checkable names."""
    base = filename.rsplit("/", 1)[-1]
    if base == "requirements.txt":
        return parse_requirements_txt(content)
    if base == "pyproject.toml":
        return parse_pyproject_toml(content)
    if base == "package.json":
        return list(parse_package_json(content).keys())
    if base == "Cargo.toml":
        return list(parse_cargo_toml(content).keys())
    return []


def manifest_parse_error(filename: str, content: str) -> Optional[str]:
    """Return why a recognized name-based manifest cannot be read, else None.

    SQG001/SQG005 consume ``extract_dependency_names``. A malformed package.json,
    pyproject.toml or Cargo.toml must not look like a manifest declaring no packages;
    coverage uses this outcome to mark those rules partial (CR-HARDENING finding 6).
    Unsupported filenames are inert, not failures.
    """
    base = filename.rsplit("/", 1)[-1]
    if base not in MANIFEST_ECOSYSTEM:
        return None
    if not content.strip():
        return f"{base} is empty"
    try:
        extract_dependency_names(filename, content)
    except (json.JSONDecodeError, tomllib.TOMLDecodeError, ValueError, AttributeError, TypeError) as exc:
        detail = str(exc).strip() or type(exc).__name__
        return f"cannot parse {base}: {detail[:180]}"
    return None


# --- Lockfiles (Sprint B) ---------------------------------------------------
# Lockfiles pin the *fully resolved* dependency tree (transitive included) to
# exact versions. That makes them ideal for the vulnerability scanner (SQG004),
# which needs an exact version to ask OSV "is this known-vulnerable?".
#
# go.sum is deliberately absent: it is a checksum ledger for the module *graph*, not
# the selected build list. It records versions MVS never picks (scan #38, firecrawl,
# 2026-11-27: 43 of 92 findings were old x/crypto, x/net, x/sys and x/text versions
# that appear in go.sum while go.mod requires only x/net v0.55.0 and no x/crypto at
# all). Go's build list is go.mod's require/indirect block, parsed by
# app.pinned.parse_go_mod and routed through VERSIONED_MANIFEST_ECOSYSTEM. Under-
# reporting transitive Go modules that appear only in the graph is the honest
# trade: `go mod graph` would execute the toolchain, which this product forbids.
#
# They are deliberately kept OUT of MANIFEST_ECOSYSTEM / extract_dependency_names.
# Those drive SQG001 (existence) and SQG005 (license), and a lockfile routinely
# names private-registry packages by their exact name. Existence-checking those
# against the *public* registry would emit a false "does not exist" CERTAIN block
# on a package that genuinely exists privately — the one thing the product promise
# forbids. So lockfiles are a separate, advisory-only channel consumed by vulns.py.

LOCKFILE_ECOSYSTEM: Dict[str, str] = {
    "package-lock.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "bun.lock": "npm",
    "poetry.lock": "pypi",
    "uv.lock": "pypi",
    "Cargo.lock": "crates",
    "Gemfile.lock": "rubygems",
    "composer.lock": "packagist",
    "packages.lock.json": "nuget",
}

# yarn.lock resolved version line — classic v1 (`version "1.2.3"`) and berry
# (`version: 1.2.3`).
_YARN_VERSION_RE = re.compile(r'^\s+version[:\s]+"?([^"\s]+)"?\s*$')


def lockfile_ecosystem(filename: str) -> str | None:
    """Return the ecosystem for a lockfile path, or None if it is not a lockfile."""
    base = filename.rsplit("/", 1)[-1]
    return LOCKFILE_ECOSYSTEM.get(base)


def _parse_toml_packages(content: str) -> List[Tuple[str, str]]:
    """Read the ``[[package]]`` array shared by poetry.lock and Cargo.lock."""
    data = tomllib.loads(content)
    packages = data.get("package")
    if not isinstance(packages, list):
        raise ValueError("unrecognized TOML lockfile schema")
    pins: List[Tuple[str, str]] = []
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        if isinstance(name, str) and isinstance(version, str):
            pins.append((name, version))
    return pins


def _walk_npm_v1(deps: dict, pins: List[Tuple[str, str]]) -> None:
    """Recurse the nested ``dependencies`` tree of a v1 package-lock.json."""
    for name, meta in deps.items():
        if not isinstance(meta, dict):
            continue
        version = meta.get("version")
        if isinstance(version, str):
            pins.append((name, version))
        nested = meta.get("dependencies")
        if isinstance(nested, dict):
            _walk_npm_v1(nested, pins)


def parse_package_lock_json(content: str) -> List[Tuple[str, str]]:
    """Extract pinned (name, version) from package-lock.json (v1, v2 and v3)."""
    data = json.loads(content)
    pins: List[Tuple[str, str]] = []
    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfileVersion 2 / 3
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict):
                continue  # "" is the root project itself
            version = meta.get("version")
            if not isinstance(version, str):
                continue
            name = key.split("node_modules/")[-1]
            if name:
                pins.append((name, version))
        return pins
    deps = data.get("dependencies")  # lockfileVersion 1
    if isinstance(deps, dict):
        _walk_npm_v1(deps, pins)
        return pins
    raise ValueError("unrecognized package-lock.json schema")


def _yarn_name(spec: str) -> str:
    """Derive a package name from a yarn descriptor like ``@babel/core@^7.0.0``."""
    spec = spec.strip().strip('"')
    # Scoped names start with '@'; the separator '@' is the *second* one.
    at = spec.find("@", 1) if spec.startswith("@") else spec.find("@")
    return spec[:at] if at > 0 else spec


def parse_yarn_lock(content: str) -> List[Tuple[str, str]]:
    """Extract pinned (name, version) from a yarn.lock (classic v1 + berry)."""
    pins: List[Tuple[str, str]] = []
    current: str | None = None
    saw_header = False
    for line in content.splitlines():
        if line and not line[0].isspace() and not line.startswith("#"):
            header = line.rstrip(":").strip()
            current = _yarn_name(header.split(",")[0])
            saw_header = True
            continue
        m = _YARN_VERSION_RE.match(line)
        if m and current and current != "__metadata":
            pins.append((current, m.group(1)))
            current = None
    if content.strip() and not saw_header:
        raise ValueError("unrecognized yarn.lock schema")
    return pins


def parse_pnpm_lock_yaml(content: str) -> List[Tuple[str, str]]:
    """Extract pinned (name, version) pairs from pnpm-lock.yaml (v6 and v9 formats).

    Parses the top-level ``packages:`` section without requiring PyYAML. Keys look like:
      - v9: ``  lodash@4.17.23:`` or ``  '@babel/core@7.24.0':``
      - v6: ``  /lodash@4.17.23:`` or ``  /@babel/core@7.24.0(peer@1.0.0):``
    """
    if content.strip() and not re.search(r"(?m)^(?:packages|importers):\s*$", content):
        raise ValueError("unrecognized pnpm-lock.yaml schema")
    pins: List[Tuple[str, str]] = []
    seen: set[Tuple[str, str]] = set()
    in_packages = False
    for raw in content.splitlines():
        if not raw or raw.startswith("#"):
            continue
        if not raw[0].isspace():
            in_packages = raw.strip() == "packages:"
            continue
        if not in_packages:
            continue
        # Package keys sit at indent level 2 (two spaces) and end with ':'
        if raw.startswith("  ") and not raw.startswith("   ") and raw.rstrip().endswith(":"):
            key = raw.strip()[:-1].strip().strip("'\"")
            if key.startswith("/"):
                key = key[1:]
            # Strip peer-dependency qualifier suffix `(peer@...)` or `_peer@...`
            if "(" in key:
                key = key.split("(", 1)[0]
            at = key.rfind("@")
            if at <= 0:
                continue
            name, version = key[:at], key[at + 1 :]
            if name and version and (name, version) not in seen:
                seen.add((name, version))
                pins.append((name, version))
    return pins


def _strip_jsonc_trailing_commas(text: str) -> str:
    """Remove trailing commas before ``}`` or ``]`` in JSONC (used by ``bun.lock``)."""
    return re.sub(r",(\s*[}\]])", r"\1", text)


def parse_bun_lock(content: str) -> List[Tuple[str, str]]:
    """Extract pinned (name, version) pairs from Bun's text ``bun.lock`` (JSONC)."""
    cleaned = _strip_jsonc_trailing_commas(content)
    data = json.loads(cleaned)
    packages = data.get("packages")
    if not isinstance(packages, dict):
        raise ValueError("unrecognized bun.lock schema")
    pins: List[Tuple[str, str]] = []
    seen: set[Tuple[str, str]] = set()
    for _key, entry in packages.items():
        if not isinstance(entry, list) or not entry or not isinstance(entry[0], str):
            continue
        spec = entry[0]  # e.g. "lodash@4.17.23" or "@babel/core@7.24.0"
        at = spec.rfind("@")
        if at <= 0:
            continue
        name, version = spec[:at], spec[at + 1 :]
        if name and version and (name, version) not in seen:
            seen.add((name, version))
            pins.append((name, version))
    return pins


def _parse_error(base: str, exc: Exception) -> ManifestPins:
    """One explicit parse-failure record, never an empty successful-looking result."""
    detail = str(exc).strip() or type(exc).__name__
    return ManifestPins(unresolved=1, parse_error=f"cannot parse {base}: {detail[:180]}")


def extract_pinned_lockfile(filename: str, content: str) -> ManifestPins:
    """Dispatch to the right lockfile parser; return pins plus parse uncertainty.

    A recognized lockfile that cannot be read is NOT the same as a lockfile with no
    dependencies. It carries ``unresolved >= 1`` and a reason so coverage can mark the
    rule partial and the verdict cannot become CLEAN (CR-HARDENING finding 6).
    Unknown files remain inert, not failures.
    """
    base = filename.rsplit("/", 1)[-1]
    recognized = base in LOCKFILE_ECOSYSTEM
    if not recognized:
        return ManifestPins()
    # go.sum is deliberately absent from LOCKFILE_ECOSYSTEM: it is a checksum ledger
    # for the module graph, not the selected build list, so it is not a version source
    # and an empty one is not a parse failure.
    if not content.strip():
        return ManifestPins(unresolved=1, parse_error=f"{base} is empty")
    try:
        if base in ("poetry.lock", "Cargo.lock", "uv.lock"):
            return ManifestPins(pins=_parse_toml_packages(content))
        if base == "package-lock.json":
            return ManifestPins(pins=parse_package_lock_json(content))
        if base == "yarn.lock":
            return ManifestPins(pins=parse_yarn_lock(content))
        if base == "pnpm-lock.yaml":
            return ManifestPins(pins=parse_pnpm_lock_yaml(content))
        if base == "bun.lock":
            return ManifestPins(pins=parse_bun_lock(content))
        if base in _EXTRA_LOCKFILE_PARSERS:
            return _EXTRA_LOCKFILE_PARSERS[base](content)
    except (tomllib.TOMLDecodeError, json.JSONDecodeError, ValueError, AttributeError, TypeError) as exc:
        return _parse_error(base, exc)
    return ManifestPins()


# --- Ecosystems we can version but not yet name-check ------------------------------
# Go, Maven, RubyGems, Packagist and NuGet manifests pin exact versions, which is all
# SQG004 needs to ask OSV whether a version is known-vulnerable. They are deliberately
# NOT in MANIFEST_ECOSYSTEM: SQG001 would then query a registry client that has no URL
# for them and report "registry unreachable" — describing a support gap as an outage.
# Parsers live in app/pinned.py; this section is only the routing table.

VERSIONED_MANIFEST_ECOSYSTEM: Dict[str, str] = {
    "go.mod": "go",
    "pom.xml": "maven",
    "build.gradle": "maven",
    "build.gradle.kts": "maven",
}

# .NET project files are named after the project, so they match on extension.
VERSIONED_MANIFEST_SUFFIXES: Dict[str, str] = {
    ".csproj": "nuget",
    ".fsproj": "nuget",
    ".vbproj": "nuget",
}

_VERSIONED_PARSERS: Dict[str, Callable[[str], ManifestPins]] = {
    "go.mod": parse_go_mod,
    "pom.xml": parse_pom_xml,
    "build.gradle": parse_build_gradle,
    "build.gradle.kts": parse_build_gradle,
}

_EXTRA_LOCKFILE_PARSERS: Dict[str, Callable[[str], ManifestPins]] = {
    "Gemfile.lock": parse_gemfile_lock,
    "composer.lock": parse_composer_lock,
    "packages.lock.json": parse_packages_lock_json,
}


def versioned_manifest_ecosystem(filename: str) -> str | None:
    """Ecosystem for a manifest we can read exact versions from, else None.

    Covers only the ecosystems absent from MANIFEST_ECOSYSTEM — callers that want "any
    file with pins" check this, `manifest_ecosystem` and `lockfile_ecosystem` in turn.
    """
    base = filename.rsplit("/", 1)[-1]
    if base in VERSIONED_MANIFEST_ECOSYSTEM:
        return VERSIONED_MANIFEST_ECOSYSTEM[base]
    dot = base.rfind(".")
    if dot > 0:
        return VERSIONED_MANIFEST_SUFFIXES.get(base[dot:].lower())
    return None


def parse_pins(filename: str, content: str) -> ManifestPins:
    """Pins plus unresolved/parse-error state for every supported dependency file.

    This is the single outcome API: lockfiles route through
    :func:`extract_pinned_lockfile`, and versioned manifests (go.mod, pom.xml,
    build.gradle, *.csproj) route through their parser. An unparseable file carries
    ``parse_error`` rather than masquerading as a successful empty result.
    """
    base = filename.rsplit("/", 1)[-1]
    if base in LOCKFILE_ECOSYSTEM:
        return extract_pinned_lockfile(filename, content)

    parser = _VERSIONED_PARSERS.get(base)
    if parser is None:
        dot = base.rfind(".")
        if dot > 0 and base[dot:].lower() in VERSIONED_MANIFEST_SUFFIXES:
            parser = parse_csproj
    if parser is None:
        return ManifestPins()
    if not content.strip():
        return ManifestPins(unresolved=1, parse_error=f"{base} is empty")
    try:
        return parser(content)
    except (json.JSONDecodeError, ValueError, AttributeError, TypeError) as exc:
        return _parse_error(base, exc)

"""Test manifest parsers: real names extracted, local/git/url refs filtered out."""

from app.manifests import (
    collect_workspace_names,
    extract_dependency_names,
    extract_pinned_lockfile,
    lockfile_ecosystem,
    manifest_ecosystem,
    parse_cargo_toml,
    parse_package_json,
    parse_pyproject_toml,
    parse_requirements_txt,
)


def test_ecosystem_mapping():
    assert manifest_ecosystem("requirements.txt") == "pypi"
    assert manifest_ecosystem("a/b/pyproject.toml") == "pypi"
    assert manifest_ecosystem("package.json") == "npm"
    assert manifest_ecosystem("Cargo.toml") == "crates"
    assert manifest_ecosystem("package-lock.json") is None  # lockfiles ignored
    assert manifest_ecosystem("README.md") is None


def test_requirements_basic_and_filters():
    content = (
        "requests==2.31.0\n"
        "Flask>=2.0  # web\n"
        "\n"
        "# a comment\n"
        "-r other.txt\n"
        "-e .\n"
        "git+https://github.com/x/y.git\n"
        "./local-pkg\n"
        "quantumllm-helper==9.9.9\n"
    )
    names = parse_requirements_txt(content)
    assert names == ["requests", "Flask", "quantumllm-helper"]


def test_pyproject_pep621_and_poetry():
    content = """
[project]
dependencies = ["httpx>=0.25", "fastapi"]

[tool.poetry.dependencies]
python = "^3.12"
pydantic = "^2.5"
mylocal = { path = "../mylocal" }
fromgit = { git = "https://example.com/x.git" }
"""
    names = parse_pyproject_toml(content)
    assert "httpx" in names and "fastapi" in names and "pydantic" in names
    assert "python" not in names
    assert "mylocal" not in names and "fromgit" not in names


def test_pyproject_pep508_direct_reference_not_registry_checked():
    """A PEP 508 direct URL reference ('name @ https://...') installs from that
    URL, not the registry — extracting the name and existence-checking it against
    PyPI would false-block a real, legitimately-installed private dependency."""
    content = """
[project]
dependencies = ["mycompany-tool @ https://internal.corp/mycompany-tool.tar.gz", "requests"]
"""
    names = parse_pyproject_toml(content)
    assert "mycompany-tool" not in names
    assert "requests" in names


def test_package_json_sections_and_filters():
    content = """
{
  "dependencies": {"left-pad": "^1.0.0", "@scope/pkg": "1.2.3", "local": "file:../local"},
  "devDependencies": {"jest": "^29"},
  "scripts": {"build": "tsc"}
}
"""
    deps = parse_package_json(content)
    assert set(deps) == {"left-pad", "@scope/pkg", "jest"}  # 'local' filtered, scripts ignored


def test_package_json_npm_alias_resolves_to_the_installed_package():
    """Scan #38 (firecrawl, 2026-11-27): `"typescript-7": "npm:typescript@7.0.2"` was
    reported as `Package 'typescript-7' does not exist in npm (404)` — CERTAIN and
    block-eligible — because the local alias *label* was sent to the registry as if it
    were a package name. `npm:` aliases install the target package under a different
    local name, so the target is the only name the registry can answer about. The label
    404s by design and that is not evidence of anything.
    """
    content = """
{
  "dependencies": {
    "typescript-7": "npm:typescript@7.0.2",
    "react-next": "npm:react@19.0.0",
    "scoped-alias": "npm:@scope/pkg@1.2.3",
    "left-pad": "^1.0.0"
  }
}
"""
    deps = parse_package_json(content)
    assert set(deps) == {"typescript", "react", "@scope/pkg", "left-pad"}
    assert "typescript-7" not in deps


def test_package_json_unreadable_spec_scheme_is_never_a_package_name():
    """A spec whose protocol the parser cannot interpret must produce no claim at all.

    Before this, any `scheme:` spec missing from the non-registry prefix list fell
    through as a package *name*, so an unread spec could 404 into a CERTAIN,
    block-eligible "hallucinated package" — a confident false statement about a
    dependency we never identified. Silence is the honest answer here; a guess is not.
    """
    content = '{"dependencies": {"mystery": "quantum:thing@1.0.0"}}'
    assert parse_package_json(content) == {}


def test_cargo_sections_and_filters():
    content = """
[dependencies]
serde = "1.0"
local = { path = "../local" }
remote = { git = "https://example.com/x" }
tokio = { version = "1", features = ["full"] }

[dev-dependencies]
criterion = "0.5"
"""
    deps = parse_cargo_toml(content)
    assert set(deps) == {"serde", "tokio", "criterion"}


def test_extract_dispatch():
    assert extract_dependency_names("requirements.txt", "requests==2\n") == ["requests"]
    assert extract_dependency_names("unknown.txt", "x") == []


# --- Lockfiles (Sprint B): pinned (name, version) for the vuln scanner -------

def test_lockfile_ecosystem_mapping():
    assert lockfile_ecosystem("package-lock.json") == "npm"
    assert lockfile_ecosystem("a/b/yarn.lock") == "npm"
    assert lockfile_ecosystem("poetry.lock") == "pypi"
    assert lockfile_ecosystem("Cargo.lock") == "crates"
    # A go.sum is a checksum ledger for the module graph, not the selected build
    # list — it must never be a vulnerability source (scan #38, see the test below).
    assert lockfile_ecosystem("go.sum") is None
    assert lockfile_ecosystem("requirements.txt") is None  # a manifest, not a lockfile


def test_lockfiles_stay_out_of_the_manifest_channel():
    # SQG001/SQG005 must never see lockfiles (private-pkg false-CERTAIN guard).
    assert manifest_ecosystem("poetry.lock") is None
    assert extract_dependency_names("poetry.lock", "[[package]]\nname='x'\n") == []


def test_parse_poetry_lock():
    content = """
[[package]]
name = "requests"
version = "2.31.0"

[[package]]
name = "urllib3"
version = "2.0.7"
"""
    assert extract_pinned_lockfile("poetry.lock", content).pins == [
        ("requests", "2.31.0"),
        ("urllib3", "2.0.7"),
    ]


def test_parse_cargo_lock():
    content = """
[[package]]
name = "serde"
version = "1.0.193"

[[package]]
name = "tokio"
version = "1.35.0"
"""
    assert extract_pinned_lockfile("Cargo.lock", content).pins == [
        ("serde", "1.0.193"),
        ("tokio", "1.35.0"),
    ]


def test_parse_package_lock_v3():
    content = """
{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "root", "version": "1.0.0"},
    "node_modules/lodash": {"version": "4.17.21"},
    "node_modules/@scope/pkg": {"version": "2.3.4"},
    "node_modules/a/node_modules/b": {"version": "0.1.0"}
  }
}
"""
    pins = extract_pinned_lockfile("package-lock.json", content).pins
    assert ("lodash", "4.17.21") in pins
    assert ("@scope/pkg", "2.3.4") in pins
    assert ("b", "0.1.0") in pins        # nested transitive, name from last segment
    assert all(name != "root" for name, _ in pins)  # the "" root entry is skipped


def test_parse_package_lock_v1():
    content = """
{
  "lockfileVersion": 1,
  "dependencies": {
    "lodash": {"version": "4.17.4"},
    "express": {"version": "4.18.2", "dependencies": {
      "accepts": {"version": "1.3.8"}
    }}
  }
}
"""
    pins = extract_pinned_lockfile("package-lock.json", content).pins
    assert ("lodash", "4.17.4") in pins
    assert ("express", "4.18.2") in pins
    assert ("accepts", "1.3.8") in pins  # nested dependency walked


def test_parse_yarn_lock_classic_and_scoped():
    content = '''\
# yarn lockfile v1
"@babel/core@^7.0.0", "@babel/core@^7.1.0":
  version "7.1.0"
  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.1.0.tgz"

lodash@^4.17.4:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"
'''
    pins = extract_pinned_lockfile("yarn.lock", content).pins
    assert ("@babel/core", "7.1.0") in pins
    assert ("lodash", "4.17.21") in pins


def test_parse_yarn_lock_berry_skips_metadata():
    content = '''\
__metadata:
  version: 6
  cacheKey: 8

"lodash@npm:^4.17.4":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"
'''
    pins = extract_pinned_lockfile("yarn.lock", content).pins
    assert ("lodash", "4.17.21") in pins
    assert all(name != "__metadata" for name, _ in pins)


def test_go_sum_is_not_a_pinned_source():
    """A go.sum entry is a checksum, not a selected build version.

    Scan #38 (firecrawl, 2026-11-27): go.sum listed seven golang.org/x/crypto versions,
    eight x/net, eleven x/sys and nine x/text — all from the module *graph* — and each
    one was reported as a vulnerable dependency. Forty-three of that scan's 92 findings
    came from this file. The module's go.mod requires only x/net v0.55.0 and no x/crypto
    at all, which is the build list; go.sum records checksums for versions the build
    never selects. The build list is parsed from go.mod by app.pinned.parse_go_mod.
    """
    content = (
        "github.com/foo/bar v1.2.3 h1:abc=\n"
        "github.com/foo/bar v1.2.3/go.mod h1:def=\n"
        "golang.org/x/crypto v0.13.0 h1:ghi=\n"
    )
    result = extract_pinned_lockfile("go.sum", content)
    assert result.pins == []
    # go.sum is not recognized, so its absence of pins is not a parse failure.
    assert result.parse_error is None


def test_malformed_lockfile_is_an_explicit_parse_failure():
    # Unreadable input must not look like a valid lockfile with zero dependencies.
    for name, content in (
        ("package-lock.json", "{ not json"),
        ("Cargo.lock", "= = ="),
        ("unknown.lock", "whatever"),
    ):
        result = extract_pinned_lockfile(name, content)
        assert result.pins == []
        if name == "unknown.lock":
            assert result.parse_error is None and result.unresolved == 0
        else:
            assert result.parse_error and result.unresolved >= 1


# --- collect_workspace_names (SQG001 workspace-internal downgrade) ----------
# Its load-bearing proof runs through the SQG001 consumer: probe 2026-11-12
# disabled the diff-manifest union in dependencies.py and exactly
# test_dependencies.py::test_manifest_declared_name_downgraded_from_diff_manifests
# went red, then the code was restored.

def test_collect_workspace_names_from_package_json():
    files = {
        "app/package.json": '{"name": "app"}',
        "packages/helper/package.json": '{"name": "helper"}',
    }
    assert collect_workspace_names(files) == {"npm": {"app", "helper"}}


def test_collect_workspace_names_from_pyproject_is_pypi_normalized():
    # PEP 503: the registry normalizes case and [-_.] runs, so the stored name must
    # too — a dependency spelled `my-lib` against a declared `my_lib` is the same
    # package (review finding, 2026-11-12).
    files = {"pyproject.toml": '[project]\nname = "my_lib"\n'}
    assert collect_workspace_names(files) == {"pypi": {"my-lib"}}


def test_collect_workspace_names_skips_fixture_manifests():
    # A fixture manifest's declared name must not legitimize a production-path 404
    # of that name (review finding, 2026-11-12) — the fixture rung carries it.
    files = {"tests/fixtures/demo/package.json": '{"name": "helper"}'}
    assert collect_workspace_names(files) == {}


def test_collect_workspace_names_skips_malformed_and_non_manifests():
    # One broken manifest must not void the set; non-manifest files carry no
    # declared names; pnpm-workspace.yaml globs point only at directories that
    # carry their own package.json — whose names are collected directly — so
    # globs contribute nothing to the set by construction.
    files = {
        "app/package.json": "{not json",
        "pyproject.toml": "not [ toml",
        "lib/math.ts": 'const name = "decoy"',
        "pnpm-workspace.yaml": "packages:\n  - 'packages/*'\n",
    }
    assert collect_workspace_names(files) == {}


def test_package_json_npm_alias_value_resolves_to_the_declared_version():
    """CR-HARDENING Phase 1 (2026-11-29): #47 resolved the alias *name* but stored
    the raw `npm:typescript@7.0.2` spec as the version, so SQG004's exact-semver
    filter dropped the pin and an advisory-bearing alias never reached OSV. The
    value must be the target's declared version/range, not the raw expression."""
    content = """
{
  "dependencies": {
    "typescript-7": "npm:typescript@7.0.2",
    "react-next": "npm:react@^19.0.0",
    "scoped-alias": "npm:@scope/pkg@2.1.0",
    "bare-alias": "npm:lodash",
    "mangled": "npm:@^1.0.0",
    "plain": "1.2.3"
  }
}
"""
    deps = parse_package_json(content)
    assert deps["typescript"] == "7.0.2"          # exact pin — OSV-checkable
    assert deps["react"] == "^19.0.0"             # range as declared — unresolved, never invented
    assert deps["@scope/pkg"] == "2.1.0"          # scoped target
    assert deps["lodash"] == ""                   # no version declared → no claim
    assert "mangled" not in str(deps) and "@^1.0.0" not in str(deps)  # unparseable → silent
    assert deps["plain"] == "1.2.3"               # non-alias specs untouched
    assert "typescript-7" not in deps             # the label never appears

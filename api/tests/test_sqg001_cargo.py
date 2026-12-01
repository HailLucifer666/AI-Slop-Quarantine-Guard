"""SQG001 on Cargo — the four false PROVEN blocks of scan #42, reproduced exactly.

Scan #42 (anomalyco/opencode @ 594875af, api/app.db, 2026-12-02) had exactly four
findings at CERTAIN + block_eligible, and all four were false:

  packages/cli-rs/crates/tui/Cargo.toml       L20  'opencode-util'
  packages/cli-rs/crates/tui/Cargo.toml       L38  'opencode-plugin'
  packages/cli-rs/crates/cli/Cargo.toml       L57  'opencode-plugin'
  packages/cli-rs/crates/plugin/Cargo.toml    L41  'opencode-api-types'

Two mechanisms combined:
  1. `foo.workspace = true` (TOML dotted key) and `foo = { workspace = true }`
     (inline table) both mean "the workspace root owns this dependency's source".
     The old parser saw a dict with no path/git and emitted the name with an empty
     version, so the repo's own crates were asked about on crates.io and 404'd.
     The workspace root is `packages/cli-rs/Cargo.toml`, NOT the repository root,
     and it declares every one of them with `path = "crates/..."`.
  2. `_name_present` anchored a name wherever the token appeared, so 'opencode-plugin'
     was reported on `ts = ["opencode-tui/ts", "opencode-plugin/ts"]` — a `[features]`
     line that mentions the name inside a string and declares nothing.

Both are covered below with the real manifest shapes, plus the negative controls
that must keep firing: a genuinely hallucinated crate, a renamed dependency, and
a private-registry source.

Sabotage probes (run 2026-12-02, each mutation re-grepped before trusting the red):
  (a) delete the `workspace is True` branch in parse_cargo_manifest -> the four
      reproduction tests go RED with 'does not exist in crates (404)', the exact
      scan #42 message (verified with the real texts below).
  (b) revert _name_present to the token search -> test_features_line_is_not_an_
      anchor goes RED (line 4 reported instead of line 2).
"""

from typing import Optional

import pytest

from app.manifests import collect_workspace_names, parse_cargo_manifest, parse_cargo_toml
from app.registries import Existence

from app.analyzers.dependencies import check_dependencies


def _lines(content: str) -> list[tuple[int, str]]:
    return list(enumerate(content.splitlines(), 1))


async def _run(
    manifest_path: str,
    content: str,
    *,
    files: Optional[dict] = None,
    exist: bool = False,
    published: Optional[set] = None,
):
    """Run SQG001 over one touched manifest with a stubbed registry.

    ``exist=False`` plus ``published`` models the real world: the names in
    ``published`` are crates that exist on crates.io, everything else 404s.
    A stub that answered MISSING for base64/serde would be harsher than the
    registry and would make the reproduction test assert the wrong thing.
    """
    tree = dict(files or {})
    tree[manifest_path] = content
    queried: list[str] = []
    known = set(published or ())

    async def fetch(path: str):
        return tree.get(path.replace("\\", "/"))

    async def exists(_ecosystem, name, _client=None):
        queried.append(name)
        if exist or name in known:
            return Existence.EXISTS
        return Existence.MISSING

    ctx = {
        "added_by_file": {manifest_path: _lines(content)},
        "fetch_file": fetch,
        "check_exists": exists,
        "workspace_names": {},
        "coverage_issues": [],
        "mode": "pr",
    }
    findings = await check_dependencies("", ctx)
    return findings, queried, ctx["coverage_issues"]


# The real workspace root, abridged to the tables that matter.
WORKSPACE_ROOT = """\
[workspace]
members = ["crates/*"]
resolver = "3"

[workspace.dependencies]
opencode-plugin = { path = "crates/plugin", default-features = false }
opencode-plugin-abi = { path = "crates/plugin-abi", features = ["host"] }
opencode-api-types = { path = "crates/api-types" }
opencode-tui = { path = "crates/tui", default-features = false }
opencode-util = { path = "crates/util" }
opentui = { version = "=0.9.9", features = ["static"] }
base64 = "0.23"
serde = "1"
"""

# The real shape of crates/tui/Cargo.toml (dotted keys + one inline table).
TUI_MANIFEST = """\
[package]
name = "opencode-tui"

[dependencies]
opencode-plugin.workspace = true
opencode-util = { workspace = true, features = ["ring"] }
base64.workspace = true
serde.workspace = true

[features]
ts = ["opencode-plugin/ts"]
luau = ["opencode-plugin/luau"]
"""


@pytest.mark.asyncio
async def test_workspace_inherited_crates_are_not_hallucinations():
    """The scan #42 reproduction: 0 findings where the old code produced 4."""
    findings, queried, issues = await _run(
        "packages/cli-rs/crates/tui/Cargo.toml",
        TUI_MANIFEST,
        files={"packages/cli-rs/Cargo.toml": WORKSPACE_ROOT},
        published={"base64", "serde"},
    )
    assert findings == [], [f.message for f in findings]
    assert "opencode-util" not in queried
    assert "opencode-plugin" not in queried
    # The genuinely published crates were still checked — the fix must not turn
    # the whole manifest into silence.
    assert "base64" in queried and "serde" in queried
    assert issues == []


@pytest.mark.asyncio
async def test_unresolvable_inheritance_is_refused_not_guessed():
    """No workspace root visible -> no claim, and an explicit coverage gap."""
    findings, queried, issues = await _run(
        "packages/cli-rs/crates/tui/Cargo.toml", TUI_MANIFEST
    )
    assert findings == [], "an unreadable source must never become a 404 claim"
    assert "opencode-util" not in queried
    assert [i.code for i in issues] == ["workspace_inheritance_unresolved"]


@pytest.mark.asyncio
async def test_hallucinated_crate_still_blocks():
    """Negative control: a real hallucination keeps its CERTAIN, block-eligible claim."""
    content = '[dependencies]\ndefinitely-not-a-real-crate = "9.9.9"\n'
    findings, _queried, _issues = await _run("Cargo.toml", content)
    assert len(findings) == 1
    assert "definitely-not-a-real-crate" in findings[0].message
    assert findings[0].confidence.name == "CERTAIN"
    assert findings[0].block_eligible is True


@pytest.mark.asyncio
async def test_features_line_is_not_an_anchor():
    """The exact scan #42 mis-anchor: a dotted declaration plus a [features] mention.

    ``opencode-plugin.workspace = true`` is invisible to a token search — the old
    ``(?![\\w.-])`` lookahead forbids the dot right after the name — while
    ``ts = ["opencode-plugin/ts"]`` matches because a slash IS allowed on the right.
    The old code therefore anchored the finding on the [features] line, which is the
    line scan #42 actually reported (cli/Cargo.toml L57). The declaration is line 2
    here; a correct anchor can only be line 2.
    """
    content = (
        "[dependencies]\n"
        "opencode-plugin.workspace = true\n"
        "\n"
        "[features]\n"
        'ts = ["opencode-plugin/ts"]\n'
    )
    root = '[workspace]\n[workspace.dependencies]\nopencode-plugin = { version = "0.1" }\n'
    findings, queried, _issues = await _run(
        "crates/tui/Cargo.toml", content, files={"Cargo.toml": root}
    )
    assert queried == ["opencode-plugin"], queried
    assert len(findings) == 1
    assert findings[0].line_start == 2, "anchored on the [features] mention instead"


@pytest.mark.asyncio
async def test_package_rename_asks_the_registry_about_the_target():
    """`alias = { package = "real" }` — the registry has never heard of the alias."""
    content = (
        "[dependencies]\n"
        'my-alias = { package = "definitely-not-a-real-crate", version = "1" }\n'
    )
    findings, queried, _issues = await _run("Cargo.toml", content)
    assert queried == ["definitely-not-a-real-crate"], queried
    assert len(findings) == 1
    assert "definitely-not-a-real-crate" in findings[0].message
    assert findings[0].line_start == 2, "must anchor on the alias's declaration line"


@pytest.mark.asyncio
async def test_private_registry_dependency_makes_no_claim():
    content = '[dependencies]\ninternal-thing = { version = "1", registry = "corp" }\n'
    findings, queried, _issues = await _run("Cargo.toml", content)
    assert findings == [] and queried == []


@pytest.mark.asyncio
async def test_workspace_crate_declared_with_path_in_root_is_silent():
    root = '[workspace]\nmembers = ["crates/*"]\n[workspace.dependencies]\nlocal-x = { path = "crates/x" }\n'
    content = "[dependencies]\nlocal-x.workspace = true\n"
    findings, queried, _issues = await _run("crates/y/Cargo.toml", content, files={"Cargo.toml": root})
    assert findings == [] and queried == []


@pytest.mark.asyncio
async def test_repo_root_workspace_is_found_at_depth_zero():
    """A single-crate repo keeps working: root Cargo.toml is the workspace root."""
    root = "[workspace]\n[workspace.dependencies]\nserde = \"1\"\n"
    content = "[dependencies]\nserde.workspace = true\n"
    findings, queried, _issues = await _run(
        "crates/a/Cargo.toml", content, files={"Cargo.toml": root}, exist=True
    )
    assert findings == [] and queried == ["serde"]


# --- parser-level pins ------------------------------------------------------

def test_parse_cargo_manifest_excludes_features_patch_replace():
    content = """\
[dependencies]
serde = "1"

[features]
ts = ["some-crate/ts"]

[patch.crates-io]
serde = { git = "https://example.com/serde" }
"""
    manifest = parse_cargo_manifest(content)
    assert [d.name for d in manifest.dependencies] == ["serde"]


def test_parse_cargo_toml_drops_inherited_names():
    # The simple view cannot state a version another file owns, so it does not
    # claim one. SQG001 uses the structured parser, which resolves the root.
    assert parse_cargo_toml("[dependencies]\nserde.workspace = true\n") == {}
    assert parse_cargo_toml('[dependencies]\nserde = "1"\n') == {"serde": "1"}


def test_collect_workspace_names_reads_cargo_package_name():
    declared = collect_workspace_names(
        {
            "packages/cli-rs/crates/util/Cargo.toml": '[package]\nname = "opencode-util"\n',
            "web/package.json": '{"name": "web"}\n',
        }
    )
    assert declared["crates"] == {"opencode-util"}
    assert declared["npm"] == {"web"}
    # An npm-declared name says nothing about crates.io, and vice versa.
    assert "web" not in declared.get("crates", set())


# --- declaration grammar (the anchor must match the format) ------------------

@pytest.mark.asyncio
async def test_bare_requirement_without_a_specifier_is_anchored():
    # `sqg-package` alone is a valid requirement. The proof corpus fixture
    # hallucinated-dependency uses exactly this shape and went 1/1 -> 0/1 when the
    # anchor demanded an `=` or `:` after the name.
    content = "requests==2.32.4\nsqg-package\n"
    findings, _queried, _issues = await _run(
        "requirements.txt", content, published={"requests"}
    )
    assert len(findings) == 1
    assert findings[0].line_start == 2
    assert "sqg-package" in findings[0].message


@pytest.mark.asyncio
async def test_compact_pyproject_array_is_anchored():
    # A one-line dependency array still declares its members.
    content = '[project]\nname = "x"\ndependencies = ["sqg-package>=1", "requests==2"]\n'
    findings, _queried, _issues = await _run(
        "pyproject.toml", content, published={"requests"}
    )
    assert len(findings) == 1
    assert findings[0].line_start == 3


@pytest.mark.asyncio
async def test_minified_package_json_is_anchored():
    # A single-line package.json declares its dependencies mid-line.
    content = '{"name": "app", "dependencies": {"sqg-package": "1.0.0"}}'
    findings, _queried, _issues = await _run("package.json", content)
    assert len(findings) == 1
    assert findings[0].line_start == 1


@pytest.mark.asyncio
async def test_declared_crate_still_downgrades_a_direct_404():
    """Second line of defence: even without inheritance, a declared crate is advisory."""
    tree = {
        "crates/util/Cargo.toml": '[package]\nname = "opencode-util"\n',
    }
    content = '[dependencies]\nopencode-util = "0.1"\n'
    tree["crates/tui/Cargo.toml"] = content
    added = {"crates/tui/Cargo.toml": _lines(content)}

    async def fetch(path):
        return tree.get(path.replace("\\", "/"))

    async def missing(_eco, _name, _client=None):
        return Existence.MISSING

    ctx = {
        "added_by_file": added,
        "fetch_file": fetch,
        "check_exists": missing,
        "workspace_names": collect_workspace_names(tree),
        "coverage_issues": [],
    }
    findings = await check_dependencies("", ctx)
    assert len(findings) == 1
    assert findings[0].block_eligible is False
    assert "workspace-internal" in findings[0].message


# --- reviewer findings, 2026-12-02 (wrong-table arrays, last element, sub-tables) ---

@pytest.mark.asyncio
async def test_last_array_element_without_a_comma_is_anchored():
    # A multi-line array's LAST element has no trailing comma. The first grammar
    # required a `,` or `]` after the closing quote and silently dropped it.
    content = (
        "[project]\n"
        'dependencies = [\n  "sqg-package>=1",\n  "requests==2",\n  "last-package"\n]\n'
    )
    findings, queried, _issues = await _run(
        "pyproject.toml", content, published={"requests"}
    )
    assert "last-package" in queried
    assert any(f.line_start == 5 for f in findings)


@pytest.mark.asyncio
async def test_a_bare_name_in_a_features_array_is_not_a_dependency():
    # `default = ["opencode-plugin"]` in [features] mentions a crate; it declares
    # nothing. Anchoring there puts a finding on a line the PR never touched.
    content = (
        "[dependencies]\n"
        'opencode-plugin.workspace = true\n'
        "[features]\n"
        'default = ["opencode-plugin"]\n'
    )
    root = '[workspace]\n[workspace.dependencies]\nopencode-plugin = { version = "0.1" }\n'
    findings, _queried, _issues = await _run(
        "crates/tui/Cargo.toml", content, files={"Cargo.toml": root}
    )
    assert len(findings) == 1
    assert findings[0].line_start == 2, "anchored on the [features] array instead"


@pytest.mark.asyncio
async def test_a_keywords_array_does_not_anchor_a_dependency():
    content = '[project]\nname = "x"\nkeywords = ["requests"]\n'
    findings, _queried, _issues = await _run("pyproject.toml", content)
    assert findings == []


@pytest.mark.asyncio
async def test_a_dependency_subtable_header_is_the_anchor():
    # `[dependencies.foo]` + `version = "1"` declares `foo`; only the header names it.
    content = '[dependencies.sqg-package]\nversion = "1.0"\nfeatures = ["x"]\n'
    findings, queried, _issues = await _run("Cargo.toml", content)
    assert queried == ["sqg-package"]
    assert len(findings) == 1
    assert findings[0].line_start == 1


@pytest.mark.asyncio
async def test_crates_io_registry_is_still_checked():
    # `registry = "crates-io"` names the DEFAULT public registry; a 404 there means
    # something. A private registry name still means nothing.
    content = '[dependencies]\nsqg-package = { version = "1", registry = "crates-io" }\n'
    findings, queried, _issues = await _run("Cargo.toml", content)
    assert queried == ["sqg-package"] and len(findings) == 1


def test_collect_workspace_names_survives_a_non_table_tool_key():
    # `tool = "x"` is valid TOML. The fallback used `.get` on it, and this function
    # runs outside any try in run_scan — one such pyproject crashed the whole scan.
    declared = collect_workspace_names(
        {"pyproject.toml": 'tool = "not a table"\n[project]\nname = "app"\n'}
    )
    assert declared["pypi"] == {"app"}


def test_collect_workspace_names_reads_poetry_name():
    declared = collect_workspace_names(
        {"pyproject.toml": '[tool.poetry]\nname = "poetry-app"\n'}
    )
    assert declared["pypi"] == {"poetry-app"}

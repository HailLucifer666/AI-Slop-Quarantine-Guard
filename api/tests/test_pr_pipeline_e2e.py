"""PR-path analysis reads real files — and its census must reflect that.

Before Wave 1E (2026-12-02), `_run_pr_analysis` passed NO file content to the
analyzers: `repo_context` had no "files", no "ast_cache", no "workspace_names", no
"fetch_file". Two consequences, both visible to users:

1. Every analyzer ran its weakest path. SQG006/SQG003 fell back from Tree-sitter
   structure to single-line regex because there was no file source.
2. The coverage census was built from `{path: "" for path in files}` — EMPTY strings
   for every touched path. `take_census` then tried to parse those empty strings as
   manifests, recorded a parse failure for each, and marked the manifest-backed rules
   PARTIAL on ordinary PRs. The gate then reported those rules as incomplete, so a
   clean PR could never be CLEAN.

The tests below pin the two halves: the bounded fetcher's contract, and the fact
that a PR with readable content is NOT marked partial (while an unreadable one is —
the negative control, which is what proves the assertion discriminates).

Sabotage probes (run 2026-12-02, each mutation re-grepped before believing the red):
  (a) restore `census = take_census({path: "" for path in files})` ->
      test_a_readable_manifest_does_not_mark_the_rule_partial goes RED;
  (b) drop the ancestor-manifest walk from fetch_pr_file_bundle ->
      test_bundle_includes_ancestor_manifests goes RED.
"""


import pytest

import app.worker as worker
from app.github_client import PrFileBundle, fetch_pr_file_bundle

PKG_DIFF = """\
--- a/web/package.json
+++ b/web/package.json
@@ -1,1 +1,1 @@
-{}
+{"dependencies": {"left-pad": "1.0.0"}}
"""


# --- the bounded fetcher ----------------------------------------------------

def _fake_fetch(tree):
    async def _fetch(_repo, path, _ref, _token):
        return tree.get(path.replace("\\", "/"))
    return _fetch


@pytest.mark.asyncio
async def test_bundle_includes_ancestor_manifests():
    tree = {
        "web/package.json": '{"dependencies": {}}',
        "package.json": '{"name": "root"}',
    }
    bundle = await fetch_pr_file_bundle(
        "org/repo", "sha", ["web/package.json"], "t", fetch_file=_fake_fetch(tree)
    )
    assert bundle.files["web/package.json"] == '{"dependencies": {}}'
    assert bundle.files["package.json"] == '{"name": "root"}', (
        "the root manifest is what says whether a name is a workspace package"
    )
    assert bundle.unread == []


@pytest.mark.asyncio
async def test_a_missing_file_is_recorded_not_silently_dropped():
    bundle = await fetch_pr_file_bundle(
        "org/repo", "sha", ["a/b.py", "a/c.py"], "t", fetch_file=_fake_fetch({"a/b.py": "x = 1\n"})
    )
    assert "a/b.py" in bundle.files
    assert "a/c.py" in bundle.unread


@pytest.mark.asyncio
async def test_the_file_cap_is_reported_as_unread():
    tree = {f"f{i}.py": "x = 1\n" for i in range(5)}
    bundle = await fetch_pr_file_bundle(
        "org/repo", "sha", list(tree), "t", max_files=2, fetch_file=_fake_fetch(tree)
    )
    assert len(bundle.files) == 2
    assert len(bundle.unread) == 3


@pytest.mark.asyncio
async def test_the_byte_cap_is_reported_as_unread():
    tree = {"a.py": "x" * 100, "b.py": "y" * 100}
    bundle = await fetch_pr_file_bundle(
        "org/repo", "sha", list(tree), "t", max_bytes=150, fetch_file=_fake_fetch(tree)
    )
    assert len(bundle.files) == 1
    assert bundle.unread == ["b.py"]


# --- the PR pipeline --------------------------------------------------------

async def _run_pr(monkeypatch, bundle):
    captured: list[dict] = []

    async def fake_diff(_repo, _pr, _token):
        return PKG_DIFF

    async def fake_bundle(_repo, _sha, _paths, _token):
        return bundle

    async def fake_run_analyzer(_rule_id, producer, _budget):
        captured.append({})
        return []

    async def fake_update(*_a, **_kw):
        return True

    async def fake_event(*_a, **_kw):
        return None

    async def fake_settings():
        return {"blocked_rules": []}

    monkeypatch.setattr(worker, "fetch_pr_diff", fake_diff)
    monkeypatch.setattr(worker, "fetch_pr_file_bundle", fake_bundle)
    monkeypatch.setattr(worker, "_run_analyzer", fake_run_analyzer)
    monkeypatch.setattr(worker, "update_check_run", fake_update)
    monkeypatch.setattr(worker, "record_event", fake_event)
    monkeypatch.setattr(worker, "get_settings", fake_settings)

    return await worker._run_pr_analysis("org/repo", 1, "sha", "t", None)


@pytest.mark.asyncio
async def test_a_readable_manifest_does_not_mark_the_rule_partial(monkeypatch):
    bundle = PrFileBundle(
        files={
            "web/package.json": '{"dependencies": {"left-pad": "1.0.0"}}',
            "package.json": '{"name": "root"}',
        }
    )
    result = await _run_pr(monkeypatch, bundle)
    statuses = {row["rule_id"]: row["status"] for row in result["coverage"]["rules"]}
    assert statuses["SQG001"] != "partial", (
        "an empty-string census made every touched manifest unparseable; real content must not"
    )


@pytest.mark.asyncio
async def test_an_unreadable_manifest_is_still_reported_as_partial(monkeypatch):
    # Negative control: the assertion above must be able to fail. An empty-string
    # manifest — the OLD `{path: ""}` census shape — cannot be parsed, so the rule is
    # honestly incomplete rather than "ran".
    result = await _run_pr(monkeypatch, PrFileBundle(files={"web/package.json": ""}))
    statuses = {row["rule_id"]: row["status"] for row in result["coverage"]["rules"]}
    assert statuses["SQG001"] == "partial"


@pytest.mark.asyncio
async def test_the_analyzers_receive_the_fetched_files(monkeypatch):
    """The same context a whole-repo scan gets: files, ast_cache, workspace_names."""
    captured: dict = {}

    async def fake_diff(_repo, _pr, _token):
        return PKG_DIFF

    async def fake_bundle(_repo, _sha, _paths, _token):
        return PrFileBundle(files={"web/package.json": '{"name": "web"}'})

    async def really_run(_rule_id, producer, _budget):
        # Call the analyzer the way the real dispatcher does, so the spy below sees
        # the context the analyzer would have seen.
        return await producer()

    async def spy(_diff, ctx):
        captured.update(ctx)
        return []

    async def fake_update(*_a, **_kw):
        return True

    async def fake_event(*_a, **_kw):
        return None

    async def fake_settings():
        return {"blocked_rules": []}

    monkeypatch.setattr(worker, "fetch_pr_diff", fake_diff)
    monkeypatch.setattr(worker, "fetch_pr_file_bundle", fake_bundle)
    monkeypatch.setattr(worker, "check_dependencies", spy)
    monkeypatch.setattr(worker, "_run_analyzer", really_run)
    monkeypatch.setattr(worker, "update_check_run", fake_update)
    monkeypatch.setattr(worker, "record_event", fake_event)
    monkeypatch.setattr(worker, "get_settings", fake_settings)

    await worker._run_pr_analysis("org/repo", 1, "sha", "t", None)

    assert captured["files"] == {"web/package.json": '{"name": "web"}'}
    assert "ast_cache" in captured
    assert captured["workspace_names"]["npm"] == {"web"}
    assert callable(captured["fetch_file"])

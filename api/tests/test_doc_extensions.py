"""One documentation-extension vocabulary — the scan #42 class of false positive.

SCAN #42 (anomalyco/opencode @ 594875af, 2026-12-02) reported 253 findings, and
111 of them — 44% of the whole report — were one documentation snippet repeated
across 18 locale directories. Every one of those 111 was avoidable: ``.mdx`` was
missing from three of the four detector-local doc-extension tuples
(``placeholders``, ``sast``, ``secrets``), while a fourth copy in ``ingest`` had
it. Four copies of one vocabulary, three of them wrong, and nothing compared them.

The fix is structural, not a list edit: ``analyzers/paths.py`` owns
``DOC_EXTENSIONS`` + ``is_doc_path()`` and every detector imports it (Kee Gate D).
These tests pin the BEHAVIOUR of each consumer, because a tuple that is imported
is not the same as a tuple that is consulted.

Sabotage probes (run 2026-12-02; each mutation verified applied by re-grepping
the file before the red was believed):
  (a) deleting ``".mdx"`` from ``DOC_EXTENSIONS`` in ``paths.py`` — four tests go
      RED: test_mdx_is_classified_by_its_own_extension..., test_sqg003_skips_
      markdown_component_docs, test_sqg002_downgrades_doc_token, and
      test_ingest_reads_docs_at_the_doc_tier. This is the scan #42 mechanism,
      reproduced exactly.
  (b) reintroducing a detector-local tuple missing ``.mdx`` inside
      ``placeholders._is_code_file`` (the three-copies-of-the-vocabulary shape
      this change removed) — test_sqg003_skips_markdown_component_docs goes RED
      again while the shared ``is_doc_path`` tests stay green. That is what
      "imports the vocabulary" does not guarantee; "consults it" does.
Each consumer's negative control (the same content on a ``.tsx`` path) must keep
PASSING under both probes — a doc fix that silences real code is not a fix.
"""

import pytest

from app.analyzers.paths import DOC_EXTENSIONS, is_doc_path
from app.analyzers.placeholders import check_placeholders
from app.analyzers.sast import check_sast
from app.analyzers.secrets import check_secrets
from app.ingest import _priority_tier


def _diff(path: str, added: list[str]) -> str:
    body = "".join(f"+{line}\n" for line in added)
    return f"--- a/{path}\n+++ b/{path}\n@@ -0,0 +1,{len(added)} @@\n{body}"


# --- the vocabulary itself -------------------------------------------------

def test_the_vocabulary_is_pinned_literally():
    # Asserted against a literal, NOT against DOC_EXTENSIONS itself: parametrizing
    # over the tuple under test means deleting ".mdx" — the exact scan #42 mechanism —
    # removes the case instead of failing it (a guard that cannot see its own bug).
    assert set(DOC_EXTENSIONS) == {".md", ".mdx", ".markdown", ".rst", ".txt", ".adoc"}


@pytest.mark.parametrize("ext", DOC_EXTENSIONS)
def test_every_declared_extension_is_a_doc_path(ext):
    assert is_doc_path(f"docs/guide{ext}") is True
    assert is_doc_path(f"GUIDE{ext.upper()}") is True  # case-insensitive


@pytest.mark.parametrize(
    "path",
    [
        "app/auth.tsx",  # the exact kind of file that must keep being scanned
        "src/index.ts",
        "run.py",
        "Cargo.toml",
        "web/package.json",
        "scripts/build.sh",
        "README",  # no extension at all is not documentation-by-extension
    ],
)
def test_code_paths_are_not_doc_paths(path):
    assert is_doc_path(path) is False


def test_mdx_is_classified_by_its_own_extension_not_a_md_suffix():
    # The mechanism of the scan #42 omission: the old tuples simply did not
    # contain ".mdx", and a suffix test on ".md" returns False for "post.mdx"
    # with no error or warning — a missing member is silent, so nobody noticed
    # the gap for four copies and 111 findings.
    assert "post.mdx".endswith(".md") is False
    assert is_doc_path("content/pt-BR/post.mdx") is True


# --- SQG003 (placeholders): the 111-finding family -------------------------

@pytest.mark.asyncio
async def test_sqg003_skips_markdown_component_docs():
    findings = await check_placeholders(
        _diff("docs/content/pt-BR/components/secrets.mdx", ["# TODO: rotate this"]), {}
    )
    assert findings == [], "prose in .mdx is not an unfinished code stub"


@pytest.mark.asyncio
async def test_sqg003_still_flags_the_same_marker_in_code():
    # Negative control: the fix must not silence real code.
    findings = await check_placeholders(
        _diff("web/app/components/secrets.tsx", ["// TODO: rotate this"]), {}
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "SQG003"


def test_ingest_reads_docs_at_the_doc_tier():
    # ingest owns the read-priority tier; .mdx must still land in the prose tier.
    assert _priority_tier("docs/guide.mdx") == 3
    assert _priority_tier("app/main.tsx") == 2


# --- SQG002 (secrets): a doc snippet is never blockable ---------------------

@pytest.mark.asyncio
async def test_sqg002_downgrades_doc_token():
    # Same distinctive token the scanner blocks on in code (see test_secrets.py
    # test_aws_key_blocks). In documentation it is a shape
    # illustration, so it must be surfaced at most as advisory.
    #
    # The path deliberately does NOT live under docs/ examples/ samples/ — those
    # directories are a separate arm of _EXAMPLE_PATH and would downgrade the
    # finding anyway, making this test pass without ever reaching the extension
    # check it exists to guard (a fixture more generous than the wire; probe run
    # 2026-12-02 found exactly that and this path is the fix).
    findings = await check_secrets(
        _diff("web/src/content/pt-BR/components/secrets.mdx", ['AWS_KEY = "AKIAIOSFODNN7REALKEY"']), {}
    )
    assert len(findings) == 1
    assert findings[0].block_eligible is False
    from app.analyzers.base import Confidence

    assert findings[0].confidence is not Confidence.CERTAIN


@pytest.mark.asyncio
async def test_sqg002_still_blocks_the_same_token_in_code():
    # Negative control.
    findings = await check_secrets(_diff("app/cfg.py", ['AWS_KEY = "AKIAIOSFODNN7REALKEY"']), {})
    assert len(findings) == 1
    assert findings[0].block_eligible is True


# --- SQG006 (SAST): no sink patterns inside prose --------------------------

@pytest.mark.asyncio
async def test_sqg006_skips_doc_files():
    findings = await check_sast(
        _diff("web/src/content/pt-BR/security.mdx", ["Call eval(user_input) to run it."]), {}
    )
    assert findings == []


@pytest.mark.asyncio
async def test_sqg006_still_flags_the_same_call_in_code():
    # Negative control.
    findings = await check_sast(_diff("run.tsx", ["eval(user_input)"]), {})
    assert len(findings) == 1
    assert findings[0].rule_id == "SQG006"

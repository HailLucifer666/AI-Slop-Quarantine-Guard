"""Shared path classifiers for the analyzers (SQG001–SQG006).

One vocabulary, one boundary rule, many consumers. A per-detector copy of this
regex is how scan #20 (openai/codex-security, 2026-11-12) happened: SQG002's own
copy matched only whole path segments, so ``tests-ts/`` (dash-suffixed segment),
a ``-fixtures.`` filename (token buried mid-segment) and ``evals/`` (absent from
the vocabulary) all read as production paths, and two fixture tokens came out
CERTAIN / block-eligible — the never-false-block promise broken by a regex.

``DOC_EXTENSIONS`` lives here for the same reason and by the same history: scan
#42 (anomalyco/opencode, 2026-12-02) produced 111 of its 253 findings from ONE
documentation snippet duplicated across 18 locale directories, because ``.mdx``
was missing from three of the four detector-local copies of this tuple (the
fourth, in ``ingest``, had it). Prose is not code; every detector that draws
that line imports the single vocabulary below (Kee Gate D).

Deliberately free of analyzer imports: pure functions so the boundary rules are
unit-testable without a diff (see tests/test_paths.py, which pins every token
AND the words the boundary rule must not swallow).
"""

import os
import re

# A test-token must be a DELIMITED word: it starts at a path boundary (segment
# start, or right after / . _ -) and ends at one. That is what keeps
# ``contest.py``, ``latest.md`` and ``testutils/`` out — "test" is only the
# test token when a delimiter or the segment edge says so.
_TEST_TOKEN = re.compile(
    r"(?:^|[/_.-])(?:tests?|testing|testdata|__tests__|__snapshots__|cypress|fixtures?|"
    r"mocks?|__mocks__|specs?|e2e|evals?|examples?|samples?|harness)(?:$|[/_.-])",
    re.IGNORECASE,
)


def in_test_path(path: str) -> bool:
    """True when a path carries a test/fixture token as a delimited word.

    Used to DOWNGRADE, never drop: material under these paths is surfaced as
    advisory, because a real leak does land in test folders — but blocking a PR
    on a fixture violates the never-false-block promise (scan #20).
    """
    return bool(_TEST_TOKEN.search(path.replace("\\", "/")))


# The one documentation-extension vocabulary. `.adoc` is included because
# ``ingest`` already read it as prose; ``.markdown`` because the old tuples did.
DOC_EXTENSIONS: tuple[str, ...] = (".md", ".mdx", ".markdown", ".rst", ".txt", ".adoc")
_DOC_EXTENSION_SET = frozenset(DOC_EXTENSIONS)


def is_doc_path(path: str) -> bool:
    """True when the path's own extension says "documentation, not code".

    Classified on the final extension (``splitext``), the honest question: what
    kind of file IS this, rather than what does its name end with. The scan #42
    false positives happened because ``.mdx`` was absent from three hand-kept
    tuples; a suffix test on a vocabulary with a missing member returns False
    silently, so the omission produced no signal anywhere.
    """
    return os.path.splitext(path.lower())[1] in _DOC_EXTENSION_SET

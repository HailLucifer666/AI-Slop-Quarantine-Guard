"""Test unified-diff parsing into added lines with correct new-file line numbers."""

import pytest

from app.diff import parse_diff

SAMPLE = """\
diff --git a/app/foo.py b/app/foo.py
index 111..222 100644
--- a/app/foo.py
+++ b/app/foo.py
@@ -1,3 +1,4 @@
 import os
+import quantumllm_helper
 x = 1
-y = 2
+y = 3
diff --git a/new.txt b/new.txt
new file mode 100644
--- /dev/null
+++ b/new.txt
@@ -0,0 +1,2 @@
+hello
+world
"""


def test_added_lines_and_numbers():
    added = parse_diff(SAMPLE)
    # foo.py: line 2 import (new), line 4 y=3 ; new.txt: lines 1,2
    assert ("app/foo.py", 2, "import quantumllm_helper") in added
    assert ("app/foo.py", 4, "y = 3") in added
    assert ("new.txt", 1, "hello") in added
    assert ("new.txt", 2, "world") in added


def test_removed_lines_ignored():
    added = parse_diff(SAMPLE)
    assert all(content != "y = 2" for _f, _l, content in added)


def test_only_added_returned():
    added = parse_diff(SAMPLE)
    # 4 added lines total
    assert len(added) == 4


def test_empty_diff():
    assert parse_diff("") == []


def test_an_added_line_shaped_like_a_dev_null_header_is_content():
    """A crafted added line `++ /dev/null` renders as `+++ /dev/null`. Prefix-only
    parsing treated it as a file header and dropped every later added line in the
    hunk — one line that hides a secret from every analyzer.

    Probe, run 2026-11-30 and green BEFORE the position-based rewrite: restoring the
    prefix-only branch (`line.startswith("+") and not line.startswith("+++")`) makes
    this test fail — the crafted line is dropped, and the two added lines after it
    with it.
    """
    diff = (
        "--- a/app/config.py\n"
        "+++ b/app/config.py\n"
        "@@ -1,1 +1,3 @@\n"
        "+++ /dev/null\n"
        "+AWS_KEY = 'AKIAIOSFODNN7REALKEY'\n"
        "+print('after')\n"
    )

    added = parse_diff(diff)

    assert added == [
        ("app/config.py", 1, "++ /dev/null"),
        ("app/config.py", 2, "AWS_KEY = 'AKIAIOSFODNN7REALKEY'"),
        ("app/config.py", 3, "print('after')"),
    ]


def test_a_second_file_without_a_git_header_is_read_as_its_own_file():
    """Concatenated diffs (`diff -u a b` output, no `diff --git` line) are what a
    non-git source produces. Only the hunk counts say where file one ends — no
    prefix distinguishes the second file's `---` from content."""
    diff = (
        "--- a/one.py\n"
        "+++ b/one.py\n"
        "@@ -1,1 +1,1 @@\n"
        "-old\n"
        "+first\n"
        "--- a/two.py\n"
        "+++ b/two.py\n"
        "@@ -1,1 +1,1 @@\n"
        "-old\n"
        "+second\n"
    )

    assert parse_diff(diff) == [("one.py", 1, "first"), ("two.py", 1, "second")]


def test_a_deleted_file_contributes_no_added_lines():
    diff = (
        "--- a/gone.py\n"
        "+++ /dev/null\n"
        "@@ -1,2 +0,0 @@\n"
        "-secret = 'x'\n"
        "-other = 'y'\n"
    )

    assert parse_diff(diff) == []


def test_line_numbers_are_per_hunk_not_cumulative():
    """The second hunk restarts at its own `+` start; a running counter would
    mis-attribute every finding in it."""
    diff = (
        "--- a/f.py\n"
        "+++ b/f.py\n"
        "@@ -1,1 +1,1 @@\n"
        "-a\n"
        "+b\n"
        "@@ -20,1 +20,1 @@\n"
        "-c\n"
        "+d\n"
    )

    assert parse_diff(diff) == [("f.py", 1, "b"), ("f.py", 20, "d")]


def test_an_unreadable_hunk_header_does_not_swallow_the_rest_of_the_hunk():
    """Counts that cannot be parsed mean "unknown", not "consumed".

    Reading them as consumed ended the hunk after its first line and dropped every
    later added line — the same hiding-a-line failure the prefix-only parser had.
    Probe, run 2026-11-30: restoring `old_left <= 0 and new_left <= 0` makes this
    test fail with only the first line captured.
    """
    diff = (
        "--- a/f.py\n"
        "+++ b/f.py\n"
        "@@ malformed header @@\n"
        "+SECRET = 'AKIAIOSFODNN7REALKEY'\n"
        "+second = 'also added'\n"
    )

    contents = [content for _f, _l, content in parse_diff(diff)]

    assert contents == ["SECRET = 'AKIAIOSFODNN7REALKEY'", "second = 'also added'"]


@pytest.mark.parametrize(
    "separator",
    ["\x0c", "\x0b", "\x85", "\u2028", "\u2029"],
    ids=["form-feed", "vertical-tab", "nel", "line-sep", "para-sep"],
)
def test_a_unicode_line_break_inside_content_cannot_hide_later_lines(separator):
    """str.splitlines() splits on far more than \\n - including a form feed, which is
    an ordinary page break in real Python source.

    Where it split, it fabricated a prefix-less line; this parser counted that line as
    *context*, so the hunk's declared counts ran out one line early, the hunk closed,
    and every added line after it was skipped. One control character inside content
    hid the rest of the file from every analyzer.

    Probe, run 2026-11-30: restoring `diff_text.splitlines()` drops the AWS key line
    and returns only ('x.py', 2, 'FIRST').
    """
    diff = (
        "--- a/x.py\n"
        "+++ b/x.py\n"
        "@@ -1,2 +1,3 @@\n"
        " ctx\n"
        f"+FIRST{separator}SECOND\n"
        "-removed\n"
        "+AWS_KEY = 'AKIAIOSFODNN7REALKEY'\n"
    )

    added = parse_diff(diff)

    assert ("x.py", 2, f"FIRST{separator}SECOND") in added
    assert ("x.py", 3, "AWS_KEY = 'AKIAIOSFODNN7REALKEY'") in added

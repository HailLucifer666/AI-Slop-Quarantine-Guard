"""Synthetic diff must round-trip through the real parse_diff: every line shows as added."""

from app.diff import parse_diff
from app.synthetic_diff import build_synthetic_diff


def test_every_line_is_added_with_correct_numbers():
    files = {"a.py": "import os\nx = 1\n"}
    parsed = parse_diff(build_synthetic_diff(files))
    assert parsed == [("a.py", 1, "import os"), ("a.py", 2, "x = 1")]


def test_multiple_files_keep_their_paths():
    files = {"src/app.py": "a = 1", "pkg/requirements.txt": "requests==2.0"}
    parsed = parse_diff(build_synthetic_diff(files))
    by_file = {p for p, _, _ in parsed}
    assert by_file == {"src/app.py", "pkg/requirements.txt"}
    assert ("pkg/requirements.txt", 1, "requests==2.0") in parsed


def test_empty_file_contributes_nothing():
    assert build_synthetic_diff({"empty.py": ""}) == ""
    assert parse_diff(build_synthetic_diff({"empty.py": ""})) == []


def test_content_that_looks_like_a_diff_header_survives_the_round_trip():
    """Whole-repo scans route every file through this generator, so a source line is
    what decides whether the parser keeps reading.

    A file line "++ /dev/null" renders inside the hunk as "+++ /dev/null". The
    prefix-only rule read that as the start of a new file, set the current path to
    /dev/null, and dropped every remaining line of the file for every analyzer - in
    a whole-repo scan, not just a pull request. The following file in the map then
    had its lines attributed to nothing.

    Probe, run 2026-11-30: restoring the prefix-only content rule
    (`line.startswith("+") and not line.startswith("+++")`) makes this assertion fail
    - line 2 is dropped and line 3 is renumbered.
    """
    files = {
        "docs/quoted-diff.md": "before\n++ /dev/null\nafter = 1\n",
        "next.py": "kept = True\n",
    }

    parsed = parse_diff(build_synthetic_diff(files))

    assert parsed == [
        ("docs/quoted-diff.md", 1, "before"),
        ("docs/quoted-diff.md", 2, "++ /dev/null"),
        ("docs/quoted-diff.md", 3, "after = 1"),
        ("next.py", 1, "kept = True"),
    ]

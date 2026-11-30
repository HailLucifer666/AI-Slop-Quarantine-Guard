"""PR diff parsing (Phase 2).

Turns a raw unified diff into the added lines with their new-file line numbers —
the input the deterministic analyzers (Phase 3) operate on.
"""

from typing import List, Tuple


def parse_diff(diff_text: str) -> List[Tuple[str, int, str]]:
    """Parse a unified diff into (file_path, new_line_number, added_content) tuples.

    Only added lines (`+`, excluding the file header) are returned, tagged with
    their line number in the new version of the file. Removed lines are ignored.

    Headers are recognised by POSITION, not by prefix alone. A `+++` line is a file
    header only when it follows a `---` header (or a `diff --git` boundary); inside a
    hunk it is content. The prefix-only version treated an added source line
    `++ /dev/null` (which renders as `+++ /dev/null`) as a file header and silently
    dropped every later added line in that hunk — one crafted line could hide a
    secret or a CVE from every analyzer.

    Args:
        diff_text: Raw unified diff.

    Returns:
        List of (file, line, content) for added lines.
    """
    results: List[Tuple[str, int, str]] = []
    current_file: str | None = None
    new_line = 0
    in_hunk = False
    expect_new_header = False
    old_left = 0
    new_left = 0

    # Split on "\n" alone, never str.splitlines(). splitlines() also breaks on \x0b,
    # \x0c, \x1c-\x1e, \x85, \u2028 and \u2029 - characters that occur INSIDE file
    # content (a form feed as a page break in Python source is ordinary). Where it
    # breaks, it fabricates a prefix-less line, which this parser counts as context:
    # the hunk's declared counts run out early, the hunk closes, and every later
    # added line in it is dropped - a secret hidden by one control character, the
    # exact failure this parser was rewritten to prevent.
    lines = diff_text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()  # the trailing newline terminates the last line, it does not start one

    for raw_line in lines:
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        if line.startswith("diff --git "):
            current_file = None
            in_hunk = False
            expect_new_header = True
            old_left = new_left = 0
            continue

        if not in_hunk:
            if line.startswith("--- "):
                expect_new_header = True
                continue
            if line.startswith("+++ ") and expect_new_header:
                path = line[4:].strip()
                current_file = (
                    None if path == "/dev/null"
                    else (path[2:] if path.startswith("b/") else path)
                )
                expect_new_header = False
                continue
            if line.startswith("@@"):
                in_hunk = True
                expect_new_header = False
                old_left, new_left = _hunk_counts(line)
                try:
                    new_seg = line.split("+", 1)[1].split(" ", 1)[0]
                    new_line = int(new_seg.split(",")[0])
                except (IndexError, ValueError):
                    new_line = 0
            continue

        if line.startswith("@@"):
            # A new hunk within the same file, even if the previous counts were short.
            old_left, new_left = _hunk_counts(line)
            try:
                new_seg = line.split("+", 1)[1].split(" ", 1)[0]
                new_line = int(new_seg.split(",")[0])
            except (IndexError, ValueError):
                new_line = 0
            continue

        if line.startswith("+"):
            if current_file:
                results.append((current_file, new_line, line[1:]))
            new_line += 1
            new_left -= 1
        elif line.startswith("-"):
            old_left -= 1
        elif line.startswith("\\"):
            pass  # "\ No newline at end of file"
        else:
            new_line += 1
            old_left -= 1
            new_left -= 1

        # The hunk header declares how many old and new lines it contains. When both
        # are consumed, the next `---` is a file header again — without that count, a
        # concatenated diff's second file was read as content of the first.
        #
        # Exactly zero, not "zero or less": a header whose counts cannot be parsed
        # yields (0, 0), and an over-consuming comparison would then end the hunk after
        # a single line and silently drop the rest of its added lines — the same
        # hiding-a-line failure this parser was rewritten to stop. With `== 0`, an
        # unparseable hunk keeps reading until the next `@@` or `diff --git` resyncs it.
        if old_left == 0 and new_left == 0:
            in_hunk = False

    return results


def _hunk_counts(header: str) -> Tuple[int, int]:
    """Old/new line counts from `@@ -a,b +c,d @@`; a missing count means 1."""
    try:
        old_seg = header.split("-", 1)[1].split(" ", 1)[0]
        new_seg = header.split("+", 1)[1].split(" ", 1)[0]
        old_count = int(old_seg.split(",")[1]) if "," in old_seg else 1
        new_count = int(new_seg.split(",")[1]) if "," in new_seg else 1
        return old_count, new_count
    except (IndexError, ValueError):
        return 0, 0

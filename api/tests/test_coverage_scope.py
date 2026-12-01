"""Coverage scope: a stylesheet is not an uninspected code language.

`fully_covered: false` has to mean "there is a blind spot you should care about".
Before this, SQG006 counted every `.css` and `.html` file as a language it failed to
inspect, so any web repository was PARTIAL forever — and the flag stopped carrying
information. Markup and stylesheets hold no sink this rule models; they are now
disclosed in the rule's detail line instead of changing its status.

Unsupported CODE languages are still reported exactly as before: a Go file in the
tree keeps SQG006 PARTIAL, because that is a real gap (nothing in the built-in
engine reads Go).

Sabotage probe (run 2026-12-02): remove `NON_CODE_LANGUAGES` from the filter (count
CSS/HTML as uncovered again) -> test_a_stylesheet_does_not_make_sast_partial goes RED
with status 'partial'. Restored, green.
"""

from app.coverage import PARTIAL, RAN, NOT_APPLICABLE, NON_CODE_LANGUAGES, plan_rule, take_census


def _status(files: dict, rule_id: str = "SQG006"):
    return plan_rule(rule_id, take_census(files))


def test_a_stylesheet_does_not_make_sast_partial():
    coverage = _status({"app.py": "x = 1\n", "site.css": "body { color: red }\n"})
    assert coverage.status == RAN, coverage.detail
    assert not any("CSS" in item for item in coverage.not_covered)
    assert "markup/stylesheet" in coverage.detail


def test_markup_alone_is_still_not_counted_as_a_code_gap():
    coverage = _status({"index.html": "<p>hi</p>\n", "app.py": "x = 1\n"})
    assert coverage.status == RAN, coverage.detail


def test_a_real_unsupported_language_still_makes_it_partial():
    # Negative control: the fix must not silence genuine blind spots.
    coverage = _status({"app.py": "x = 1\n", "main.go": "package main\n"})
    assert coverage.status == PARTIAL
    assert any("Go" in item for item in coverage.not_covered)


def test_only_assets_means_not_applicable():
    coverage = _status({"site.css": "body {}\n"})
    assert coverage.status == NOT_APPLICABLE


def test_the_asset_set_is_exactly_markup_and_stylesheets():
    # Pinned so widening it is a deliberate act: adding a real language here would
    # hide a blind spot.
    assert NON_CODE_LANGUAGES == frozenset({"HTML", "CSS"})

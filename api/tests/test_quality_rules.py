"""Wave 3D — three ranked HEURISTIC detectors, each with its refusals pinned.

SQG012 broken local imports · SQG013 vacuous tests · SQG014 silently discarded errors

All three are advisory. Their value comes from precision, so most of these tests are
about what they must NOT say: a delegating test, an external import, a handler that
logs, a wildcard module.

Sabotage probes (run 2026-12-03, each green before and red after):
  (a) drop the local-call exemption in SQG013
      -> test_a_delegating_test_is_not_accused RED;
  (b) treat an unknown local target module as absent in SQG012
      -> test_an_invisible_target_module_is_not_accused RED;
  (c) flag any handler body in SQG014
      -> test_a_handler_that_logs_is_not_flagged RED.
"""

import asyncio

import pytest

from app.analyzers.base import finalize
from app.analyzers.error_paths import check_error_paths
from app.analyzers.local_imports import check_local_imports
from app.analyzers.test_quality import check_test_quality
from app.coverage import plan_rule, take_census


def _ctx(files: dict) -> dict:
    return {
        "files": files,
        "added_by_file": {
            path: list(enumerate(content.splitlines(), 1))
            for path, content in files.items()
        },
        "mode": "repo",
    }


def _run(analyzer, files: dict) -> list:
    return finalize(asyncio.run(analyzer("", _ctx(files))))


# --- SQG013: vacuous tests ---------------------------------------------------------


def test_a_test_that_calls_code_and_asserts_nothing_is_flagged():
    findings = _run(check_test_quality, {
        "tests/test_math.py": (
            "from mathx import add\n\n\n"
            "def test_add():\n"
            "    add(1, 2)\n"
        ),
    })
    assert len(findings) == 1
    assert findings[0].rule_id == "SQG013"
    assert findings[0].line_start == 4
    assert findings[0].input_class == "python_test_no_assertions"


def test_a_test_with_a_real_assertion_is_silent():
    findings = _run(check_test_quality, {
        "tests/test_math.py": (
            "from mathx import add\n\n\n"
            "def test_add():\n"
            "    assert add(1, 2) == 3\n"
        ),
    })
    assert findings == []


def test_a_constant_true_assertion_is_flagged():
    findings = _run(check_test_quality, {
        "tests/test_math.py": (
            "def test_add():\n"
            "    assert True\n"
        ),
    })
    assert len(findings) == 1
    assert findings[0].input_class == "python_test_trivial_assertion"


def test_a_delegating_test_is_not_accused():
    """`def test_x(): scenario()` may assert inside the helper — refuse."""
    findings = _run(check_test_quality, {
        "tests/test_flow.py": (
            "def scenario():\n"
            "    assert 1 + 1 == 2\n\n\n"
            "def test_flow():\n"
            "    scenario()\n"
        ),
    })
    assert findings == []


def test_a_skipping_test_is_not_accused():
    findings = _run(check_test_quality, {
        "tests/test_math.py": (
            "import pytest\n\n\n"
            "def test_add():\n"
            "    pytest.skip('not supported here')\n"
        ),
    })
    assert findings == []


def test_an_empty_test_body_is_flagged():
    findings = _run(check_test_quality, {
        "tests/test_math.py": "def test_add():\n    pass\n",
    })
    assert len(findings) == 1
    assert findings[0].input_class == "python_test_empty"


def test_a_helper_style_assertion_call_counts():
    findings = _run(check_test_quality, {
        "tests/test_math.py": (
            "def test_add():\n"
            "    check_equal(1 + 1, 2)\n"
        ),
    })
    assert findings == []


def test_a_non_test_file_is_not_scanned():
    findings = _run(check_test_quality, {
        "app/math.py": "def test_shaped():\n    add(1, 2)\n",
    })
    assert findings == []


def test_the_capability_is_not_applicable_without_test_files():
    coverage = plan_rule("SQG013", take_census({"app/main.py": "x = 1\n"}))
    assert coverage.status == "not_applicable"


def test_the_capability_runs_when_a_test_file_is_present():
    coverage = plan_rule(
        "SQG013", take_census({"tests/test_a.py": "def test_a():\n    pass\n"})
    )
    assert coverage.status == "ran"


# --- SQG014: silently discarded errors ---------------------------------------------


def test_a_bare_except_pass_is_high_confidence():
    findings = _run(check_error_paths, {
        "app/io.py": "def read():\n    try:\n        open('x')\n    except:\n        pass\n",
    })
    assert len(findings) == 1
    assert findings[0].rule_id == "SQG014"
    assert findings[0].confidence.value == "HIGH"
    assert findings[0].line_start == 4


def test_a_named_except_pass_is_medium_confidence():
    findings = _run(check_error_paths, {
        "app/io.py": (
            "def read():\n"
            "    try:\n"
            "        open('x')\n"
            "    except ValueError:\n"
            "        pass\n"
        ),
    })
    assert len(findings) == 1
    assert findings[0].confidence.value == "MEDIUM"


def test_a_handler_that_logs_is_not_flagged():
    findings = _run(check_error_paths, {
        "app/io.py": (
            "def read(logger):\n"
            "    try:\n"
            "        open('x')\n"
            "    except ValueError as exc:\n"
            "        logger.warning('cannot read: %s', exc)\n"
        ),
    })
    assert findings == []


def test_a_handler_that_returns_a_fallback_is_not_flagged():
    findings = _run(check_error_paths, {
        "app/io.py": (
            "def read():\n"
            "    try:\n"
            "        return open('x')\n"
            "    except ValueError:\n"
            "        return None\n"
        ),
    })
    assert findings == []


def test_a_loop_skip_handler_is_not_flagged():
    findings = _run(check_error_paths, {
        "app/io.py": (
            "def read_all(items):\n"
            "    for item in items:\n"
            "        try:\n"
            "            parse(item)\n"
            "        except ValueError:\n"
            "            continue\n"
        ),
    })
    assert findings == []


def test_contextlib_suppress_is_not_touched():
    findings = _run(check_error_paths, {
        "app/io.py": (
            "import contextlib\n\n\n"
            "def read():\n"
            "    with contextlib.suppress(FileNotFoundError):\n"
            "        open('x')\n"
        ),
    })
    assert findings == []


def test_an_ellipsis_handler_is_flagged():
    findings = _run(check_error_paths, {
        "app/io.py": "def read():\n    try:\n        open('x')\n    except:\n        ...\n",
    })
    assert len(findings) == 1


# --- SQG012: broken local imports --------------------------------------------------


def test_a_valid_local_import_is_silent():
    findings = _run(check_local_imports, {
        "pkg/__init__.py": "def good():\n    return 1\n",
        "pkg/mod.py": "from pkg import good\n",
    })
    assert findings == []


def test_a_missing_local_symbol_is_flagged():
    findings = _run(check_local_imports, {
        "pkg/__init__.py": "def good():\n    return 1\n",
        "pkg/mod.py": "from pkg import renamed\n",
    })
    assert len(findings) == 1
    assert findings[0].rule_id == "SQG012"
    assert "renamed" in findings[0].message
    assert findings[0].confidence.value == "MEDIUM"


def test_a_relative_import_is_resolved_against_the_package():
    findings = _run(check_local_imports, {
        "pkg/__init__.py": "",
        "pkg/core.py": "def helper():\n    return 1\n",
        "pkg/mod.py": "from .core import helper\n",
    })
    assert findings == []


def test_a_missing_relative_symbol_is_flagged():
    findings = _run(check_local_imports, {
        "pkg/__init__.py": "",
        "pkg/core.py": "def helper():\n    return 1\n",
        "pkg/mod.py": "from .core import gone\n",
    })
    assert len(findings) == 1


def test_a_submodule_import_is_valid():
    findings = _run(check_local_imports, {
        "pkg/__init__.py": "",
        "pkg/sub.py": "VALUE = 1\n",
        "pkg/mod.py": "from pkg import sub\n",
    })
    assert findings == []


def test_an_external_import_is_never_judged_here():
    findings = _run(check_local_imports, {
        "app/main.py": "from requests import definitely_not_a_real_symbol\n",
    })
    assert findings == []


def test_an_invisible_target_module_is_not_accused():
    """PR bundles hold changed files only; an absent module means "cannot see"."""
    findings = _run(check_local_imports, {
        "app/main.py": "from app.settings import VALUE\n",
    })
    assert findings == []


def test_a_definition_under_type_checking_is_still_declared():
    """The name is bound for type checkers and often re-exported; absence there is
    not a fact about this module. The old shape reader only looked at plain
    module-level statements and would have accused this import."""
    findings = _run(check_local_imports, {
        "pkg/__init__.py": (
            "from typing import TYPE_CHECKING\n"
            "if TYPE_CHECKING:\n"
            "    from ._types import Config as Config\n"
        ),
        "pkg/_types.py": "class Config: ...\n",
        "pkg/mod.py": "from pkg import Config\n",
    })
    assert findings == []


def test_a_namespace_module_is_refused():
    findings = _run(check_local_imports, {
        "pkg/__init__.py": (
            "def __getattr__(name):\n"
            "    raise AttributeError(name)\n"
        ),
        "pkg/mod.py": "from pkg import anything\n",
    })
    assert findings == []


def test_an_optional_import_fallback_is_refused():
    findings = _run(check_local_imports, {
        "pkg/__init__.py": "def good():\n    return 1\n",
        "pkg/mod.py": (
            "try:\n"
            "    from pkg import gone\n"
            "except ImportError:\n"
            "    gone = None\n"
        ),
    })
    assert findings == []


def test_only_changed_lines_are_reported_in_pr_mode():
    files = {
        "pkg/__init__.py": "def good():\n    return 1\n",
        "pkg/mod.py": "from pkg import renamed\nx = 1\n",
    }
    context = {
        "files": files,
        "added_by_file": {"pkg/mod.py": [(2, "x = 1")]},
        "mode": "pr",
    }
    assert asyncio.run(check_local_imports("", context)) == []


def test_src_layout_maps_to_the_package_name():
    findings = _run(check_local_imports, {
        "src/pkg/__init__.py": "def good():\n    return 1\n",
        "src/pkg/mod.py": "from pkg import gone\n",
    })
    assert len(findings) == 1


@pytest.mark.parametrize("path,expected", [
    ("src/pkg/mod.py", "pkg.mod"),
    ("pkg/__init__.py", "pkg"),
    ("lib/pkg/deep/__init__.py", "pkg.deep"),
])
def test_module_name_derivation(path, expected):
    from app.analyzers.local_imports import module_name

    assert module_name(path) == expected


def test_an_optional_import_fallback_is_not_an_error_path():
    """`try: import x / except ImportError: pass` is the optional-dependency idiom —
    SQG011's own refusal logic treats it as legitimate."""
    findings = _run(check_error_paths, {
        "app/io.py": (
            "try:\n"
            "    import rapidjson\n"
            "except ImportError:\n"
            "    pass\n"
        ),
    })
    assert findings == []

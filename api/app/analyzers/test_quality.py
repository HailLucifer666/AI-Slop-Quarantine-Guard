"""SQG013 — a test that cannot fail is not a test.

The characteristic failure of AI-written tests is not a wrong assertion; it is no
assertion at all. A test that calls the code under test and checks nothing passes on a
broken implementation, which makes it worse than no test: it reports safety.

Three shapes are flagged in Python test files:

1. **No assertions.** The body contains neither an `assert` nor a call to a known
   assertion helper, and it does not delegate to a helper defined in the same file —
   delegation is skipped because the helper may assert internally.
2. **Only trivially-true assertions.** `assert True`, `assert 1`, `assert "ok"` — the
   assertion exists and cannot fail.
3. **An empty body.** `pass` or `...` where a test should be.

Precision controls, each one deliberate:
* Only `def test_*` in a test path (`tests/`, `test_*.py`, `*_test.py`).
* `pytest.skip` / `pytest.xfail` bodies are excluded: skipping is a decision, not a
  vacuous test.
* A call to any function DEFINED IN THE SAME FILE makes the test "delegating" and it is
  not flagged — that helper may assert, and this rule refuses to guess.
* Any call whose name carries assertion vocabulary (`assert*`, `expect*`, `raises`,
  `warns`, `fail`, `check*`, `verify*`, `should*`) counts as an assertion.

Everything is HEURISTIC and advisory. A vacuous test is a real defect but it cannot
break production, so this rule must never be allowed to block a merge.
"""

from __future__ import annotations

import ast
import re
from typing import List, Set, Tuple

from app.analyzers.paths import in_test_path

from .base import Confidence, Evidence, Finding

RULE_ID = "SQG013"

_ASSERTION_NAME = re.compile(
    r"(assert|expect|raises|warns|fail|check|verify|should)", re.IGNORECASE
)
_SKIP_CALLS = frozenset({"skip", "xfail"})


def is_python_test_file(path: str) -> bool:
    lowered = path.replace("\\", "/").lower()
    if not lowered.endswith(".py"):
        return False
    base = lowered.rsplit("/", 1)[-1]
    if base == "conftest.py":
        return False
    return (
        base.startswith("test_")
        or base.endswith("_test.py")
        or in_test_path(path)
    )


def _callee_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _is_skip_call(call: ast.Call) -> bool:
    return _callee_name(call.func) in _SKIP_CALLS


def _is_trivial_assert(statement: ast.Assert) -> bool:
    """``assert True`` / ``assert 1`` / ``assert "x"`` — cannot fail."""
    test = statement.test
    if isinstance(test, ast.Constant):
        return bool(test.value)
    return False


def _walk_body(body: List[ast.stmt]):
    """Nodes in this test's own body — a nested helper has its own body."""
    stack: List[ast.AST] = list(body)
    while stack:
        node = stack.pop()
        yield node
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                                  ast.Lambda)):
                continue
            stack.append(child)


def _body_shape(
    node: ast.AST, local_names: Set[str]
) -> Tuple[int, int, int, int, bool]:
    """(assertions, trivial, external_calls, local_calls, skipped)."""
    assertions = 0
    trivial = 0
    external_calls = 0
    local_calls = 0
    skipped = False
    for child in _walk_body(getattr(node, "body", [])):
        if isinstance(child, ast.Assert):
            assertions += 1
            if _is_trivial_assert(child):
                trivial += 1
            continue
        if isinstance(child, ast.Call):
            name = _callee_name(child.func)
            if name in _SKIP_CALLS:
                skipped = True
                continue
            if _ASSERTION_NAME.search(name):
                assertions += 1
                continue
            if not name:
                continue
            if name in local_names:
                local_calls += 1
            else:
                external_calls += 1
    return assertions, trivial, external_calls, local_calls, skipped


def _has_only_pass(body: List[ast.stmt]) -> bool:
    if len(body) == 1 and isinstance(body[0], ast.Pass):
        return True
    return (
        len(body) == 1
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and body[0].value.value is Ellipsis
    )


def _finding(path: str, line: int, message: str, snippet: str, kind: str) -> Finding:
    return Finding(
        category="test_quality",
        confidence=Confidence.MEDIUM,
        block_eligible=False,
        file_path=path,
        line_start=max(1, line),
        line_end=max(1, line),
        message=message,
        evidence=Evidence(snippet=snippet or path),
        tool="python:ast",
        rule_id=RULE_ID,
        input_class=f"python_test_{kind}",
        limitations=[
            "a helper called from another file may assert on the test's behalf",
            "only Python test files are inspected",
        ],
    )


async def check_test_quality(diff: str, repo_context: dict) -> List[Finding]:
    """Flag Python test functions that cannot fail."""
    files = repo_context.get("files")
    if not isinstance(files, dict):
        return []
    findings: List[Finding] = []

    for path, content in files.items():
        if not is_python_test_file(path):
            continue
        try:
            tree = ast.parse(content, filename=path)
        except (SyntaxError, ValueError):
            continue
        lines = content.splitlines()
        local_names = {
            node.name
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if not node.name.startswith("test"):
                continue
            snippet = lines[node.lineno - 1].strip() if node.lineno <= len(lines) else path
            if _has_only_pass(node.body):
                findings.append(_finding(
                    path, node.lineno,
                    f"test '{node.name}' has an empty body; it asserts nothing",
                    snippet, "empty",
                ))
                continue
            assertions, trivial, external_calls, local_calls, skipped = _body_shape(
                node, local_names
            )
            if skipped and assertions == 0:
                continue
            if local_calls and assertions == 0:
                # It delegates to a helper in this file, which may assert on its
                # behalf. Refusing here is what keeps the rule off the ordinary
                # `def test_x(): run_scenario()` pattern.
                continue
            if assertions == 0 and external_calls == 0:
                findings.append(_finding(
                    path, node.lineno,
                    f"test '{node.name}' calls nothing and asserts nothing",
                    snippet, "no_assertions",
                ))
                continue
            if assertions == 0 and external_calls > 0:
                findings.append(_finding(
                    path, node.lineno,
                    f"test '{node.name}' calls code but asserts nothing, so it "
                    "passes whatever the code does",
                    snippet, "no_assertions",
                ))
                continue
            if assertions > 0 and trivial == assertions and external_calls == 0:
                findings.append(_finding(
                    path, node.lineno,
                    f"test '{node.name}' asserts only a constant-true expression, "
                    "which cannot fail",
                    snippet, "trivial_assertion",
                ))
    return findings

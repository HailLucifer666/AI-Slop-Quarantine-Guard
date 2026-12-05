"""SQG014 — an error path that does nothing is a decision nobody made.

`except: pass` is the shape that makes a failure invisible: the call raised, the handler
discarded the reason, and the program continued as if nothing had happened. It is also
the shape AI-written code reaches for when a call does not typecheck — silencing the
error is easier than handling it.

What is flagged: an `except` handler whose ENTIRE body is `pass` or `...`. Nothing else
is a claim:
* a handler that logs, re-raises, returns a value, or sets a fallback is doing
  something deliberate and is silent here;
* `contextlib.suppress(...)` is an explicit "ignore this" idiom and is not touched;
* `except ...: continue` inside a loop may be a documented skip and is not flagged —
  only a handler that literally does nothing is.

Confidence is HIGH for a bare `except:` (it catches KeyboardInterrupt and SystemExit as
well) and MEDIUM for a named handler (the author at least named the class they meant to
swallow). Category `error_handling` is not blockable.
"""

from __future__ import annotations

import ast
from typing import List

from .base import Confidence, Evidence, Finding

RULE_ID = "SQG014"


def _handler_name(handler: ast.ExceptHandler) -> str:
    if handler.type is None:
        return ""
    if isinstance(handler.type, ast.Name):
        return handler.type.id
    if isinstance(handler.type, ast.Attribute):
        return handler.type.attr
    if isinstance(handler.type, ast.Tuple):
        return ", ".join(
            node.id if isinstance(node, ast.Name) else "..."
            for node in handler.type.elts
        )
    return "?"


_OPTIONAL_IMPORT = frozenset({"ImportError", "ModuleNotFoundError"})


def _is_optional_import_fallback(handler: ast.ExceptHandler) -> bool:
    """`try: import x / except ImportError: pass` is the documented optional idiom."""
    if handler.type is None:
        return False
    nodes = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    names = {
        node.id if isinstance(node, ast.Name) else getattr(node, "attr", "")
        for node in nodes
    }
    return bool(names) and names <= _OPTIONAL_IMPORT


def _is_silent(body: List[ast.stmt]) -> bool:
    if len(body) != 1:
        return False
    statement = body[0]
    if isinstance(statement, ast.Pass):
        return True
    return (
        isinstance(statement, ast.Expr)
        and isinstance(statement.value, ast.Constant)
        and statement.value.value is Ellipsis
    )


async def check_error_paths(diff: str, repo_context: dict) -> List[Finding]:
    """Flag `except` handlers whose entire body discards the error."""
    files = repo_context.get("files")
    if not isinstance(files, dict):
        return []
    findings: List[Finding] = []
    for path, content in files.items():
        if not path.lower().endswith(".py"):
            continue
        try:
            tree = ast.parse(content, filename=path)
        except (SyntaxError, ValueError):
            continue
        lines = content.splitlines()
        for node in ast.walk(tree):
            if not isinstance(node, ast.ExceptHandler):
                continue
            if not _is_silent(node.body):
                continue
            if _is_optional_import_fallback(node):
                continue
            caught = _handler_name(node)
            snippet = lines[node.lineno - 1].strip() if node.lineno <= len(lines) else path
            bare = node.type is None
            findings.append(Finding(
                category="error_handling",
                confidence=Confidence.HIGH if bare else Confidence.MEDIUM,
                block_eligible=False,
                file_path=path,
                line_start=max(1, node.lineno),
                line_end=max(1, min(node.end_lineno or node.lineno, len(lines) or node.lineno)),
                message=(
                    "bare 'except:' discards every error, including "
                    "KeyboardInterrupt and SystemExit"
                    if bare else
                    f"'except {caught}' discards the error silently; nothing is "
                    "logged, re-raised, or handled"
                ),
                evidence=Evidence(snippet=snippet),
                tool="python:ast",
                rule_id=RULE_ID,
                input_class="python_bare_except" if bare else "python_except_pass",
                limitations=[
                    "a handler that calls a logging helper is not flagged",
                    "only an entirely empty handler body is reported",
                ],
                fix_suggestion=(
                    "catch the specific exception you can handle, log what was "
                    "discarded, or let it propagate"
                ),
            ))
    return findings

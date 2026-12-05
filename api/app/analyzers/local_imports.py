"""SQG012 — a local import that nothing in the repository declares.

The AI-edit failure this catches: a symbol is renamed or deleted in one file, and an
untouched file still imports the old name. Python raises ImportError when that module is
imported, so a test suite may not even collect — and a whole-repo scan is the right
place to see both sides.

How the claim is bounded:

* **Local only.** The import's root must be a module the repository itself defines. An
  external package is SQG001/SQG011's business, and guessing about one from here would
  duplicate a stronger rule with a weaker method.
* **Both sides must be visible.** If the imported module is not in the ingested set
  (a PR bundle holds only changed files and ancestor manifests), the import is skipped
  — the rule says nothing rather than "unknown means missing".
* **Closed namespaces only.** A module with a wildcard import or ``__getattr__`` can
  define any name; absence there proves nothing.
* **Relative imports are resolved, not guessed.** ``from .x import y`` is resolved
  against the importing file's package, and one that escapes the top level is skipped.

HEURISTIC by construction: Python namespaces are mutable at runtime, so this can be
reported but never proven. Category ``reachability`` is not blockable.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Mapping, Optional, Set

from .base import Confidence, Evidence, Finding

RULE_ID = "SQG012"

# Source roots stripped before a path becomes a module name. A repo that ships
# `src/pkg/...` defines module `pkg`, not `src.pkg`.
_SOURCE_ROOTS = frozenset({"src", "lib", "python"})
_IMPORT_FAILURES = frozenset({"ImportError", "ModuleNotFoundError", "Exception", "BaseException"})


@dataclass
class _Module:
    names: Set[str] = field(default_factory=set)
    open_namespace: bool = False


def module_name(path: str) -> Optional[str]:
    """``src/pkg/mod.py`` -> ``pkg.mod``; ``pkg/mod/__init__.py`` -> ``pkg.mod``."""
    parts = path.replace("\\", "/").split("/")
    if len(parts) > 1 and parts[0].lower() in _SOURCE_ROOTS:
        parts = parts[1:]
    if not parts or not parts[-1].endswith(".py"):
        return None
    if parts[-1] == "__init__.py":
        parts = parts[:-1]
    else:
        parts[-1] = parts[-1][:-3]
    if not parts or not all(part.isidentifier() for part in parts):
        return None
    return ".".join(parts)


def _absolute_module(
    dotted: str, is_package: bool, level: int, module: Optional[str]
) -> Optional[str]:
    """PEP 328 resolution of a relative import; None when it escapes the top level."""
    if level == 0:
        return module
    package = dotted if is_package else dotted.rpartition(".")[0]
    parts = package.split(".") if package else []
    keep = len(parts) - (level - 1)
    if keep <= 0:
        return None
    target = ".".join(parts[:keep])
    return f"{target}.{module}" if module else target


def _callee_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _shape(tree: ast.Module) -> _Module:
    """Names this module binds, and whether its namespace is closed and enumerable.

    Walks the WHOLE tree rather than `tree.body`. A definition under
    `if TYPE_CHECKING:` or a version-conditional block still binds the name at import
    time for the cases that matter, and a nested function's local name is harmless to
    count: over-collection can only SUPPRESS a finding here, which is the safe
    direction for a rule whose claim is "nothing declares this".
    """
    surface = _Module()
    for statement in ast.walk(tree):
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            surface.names.add(statement.name)
            if statement.name == "__getattr__":
                surface.open_namespace = True
        elif isinstance(statement, ast.ClassDef):
            surface.names.add(statement.name)
        elif isinstance(statement, (ast.Assign, ast.AnnAssign)):
            targets = (
                statement.targets if isinstance(statement, ast.Assign) else [statement.target]
            )
            for target in targets:
                for node in ast.walk(target):
                    if isinstance(node, ast.Name):
                        surface.names.add(node.id)
                        if node.id == "__getattr__":
                            surface.open_namespace = True
        elif isinstance(statement, ast.ImportFrom):
            if any(alias.name == "*" for alias in statement.names):
                surface.open_namespace = True
                continue
            for alias in statement.names:
                surface.names.add(alias.asname or alias.name)
        elif isinstance(statement, ast.Import):
            for alias in statement.names:
                surface.names.add(alias.asname or alias.name.split(".")[0])
    return surface


def _catches_import_failure(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    nodes = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    for node in nodes:
        name = _callee_name(node)
        if name and name.rsplit(".", 1)[-1] in _IMPORT_FAILURES:
            return True
    return False


def _optional_import_lines(tree: ast.Module) -> Set[int]:
    """Line numbers of imports inside a `try` that catches ImportError."""
    lines: Set[int] = set()

    def visit(node: ast.AST, tolerant: bool) -> None:
        if isinstance(node, ast.Try):
            inner = tolerant or any(_catches_import_failure(h) for h in node.handlers)
            for statement in node.body:
                visit(statement, inner)
            for handler in node.handlers:
                for statement in handler.body:
                    visit(statement, tolerant)
            for statement in list(node.orelse) + list(node.finalbody):
                visit(statement, tolerant)
            return
        if tolerant and isinstance(node, (ast.Import, ast.ImportFrom)):
            lines.add(node.lineno)
        for child in ast.iter_child_nodes(node):
            visit(child, tolerant)

    visit(tree, False)
    return lines


def _changed_lines(added_by_file: Mapping[str, Iterable], path: str) -> Set[int]:
    numbers: Set[int] = set()
    for entry in added_by_file.get(path, ()):
        try:
            numbers.add(int(entry[0]))
        except (TypeError, ValueError, IndexError):
            continue
    return numbers


async def check_local_imports(diff: str, repo_context: dict) -> List[Finding]:
    """Flag imports of a local symbol no module in the repository declares."""
    files = repo_context.get("files")
    if not isinstance(files, dict):
        return []
    added_by_file = repo_context.get("added_by_file")
    added: Mapping[str, Iterable] = (
        added_by_file if isinstance(added_by_file, Mapping) else {}
    )

    modules: Dict[str, _Module] = {}
    trees: Dict[str, ast.Module] = {}
    packages: Dict[str, bool] = {}
    for path, content in files.items():
        dotted = module_name(path)
        if dotted is None:
            continue
        try:
            tree = ast.parse(content, filename=path)
        except (SyntaxError, ValueError):
            continue
        trees[path] = tree
        modules[dotted] = _shape(tree)
        packages[dotted] = path.replace("\\", "/").endswith("__init__.py")

    if not modules:
        return []
    top_level = {dotted.split(".")[0] for dotted in modules}
    findings: List[Finding] = []

    for path, tree in trees.items():
        dotted = module_name(path)
        if dotted is None:
            continue
        is_package = packages.get(dotted, False)
        changed = _changed_lines(added, path)
        optional_lines = _optional_import_lines(tree)
        lines = files[path].splitlines()
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom):
                continue
            if node.lineno in optional_lines:
                continue
            if changed and node.lineno not in changed:
                continue
            target = _absolute_module(dotted, is_package, node.level, node.module)
            if target is None:
                continue
            if node.level == 0 and target.split(".")[0] not in top_level:
                continue  # an external package: SQG001/SQG011 own that claim
            target_module = modules.get(target)
            if target_module is None:
                continue  # both sides are not visible; say nothing
            if target_module.open_namespace:
                continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                if alias.name in target_module.names:
                    continue
                if f"{target}.{alias.name}" in modules:
                    continue
                snippet = (
                    lines[node.lineno - 1].strip() if node.lineno <= len(lines) else path
                )
                findings.append(Finding(
                    category="reachability",
                    confidence=Confidence.MEDIUM,
                    block_eligible=False,
                    file_path=path,
                    line_start=max(1, node.lineno),
                    line_end=max(1, node.lineno),
                    message=(
                        f"'{alias.name}' is imported from '{target}', but no module "
                        "in this repository declares it; the import raises ImportError"
                    ),
                    evidence=Evidence(snippet=snippet or path),
                    tool="python:ast",
                    rule_id=RULE_ID,
                    input_class="python_local_import",
                    limitations=[
                        "Python can extend a module namespace at runtime, so this is "
                        "reported as a heuristic",
                        "only modules present in the ingested file set are resolved",
                    ],
                ))
    return findings

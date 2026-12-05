"""SQG011 — closed-world symbol checks against the exact pinned SDK surface.

The defect this catches is the signature failure of AI-written code: the model invents
a plausible API. ``from anthropic import FakeClient``, or ``max_output_tokens=`` where
the SDK takes ``max_tokens``. Both can pass a type checker that never resolved the
package, and both fail at runtime — if the line is ever executed.

A finding is emitted **only** when all four invariants hold, and every one of them is
a refusal elsewhere:

1. **Exact pin** — the distribution's version came from a lockfile or an ``==`` line.
   A range means the installed version is unknown, so absence in one release proves
   nothing.
2. **Unambiguous binding** — a top-level ``from pkg import name``, or a call whose
   callee was resolved through an import, a parameter annotation, a variable
   annotation, or an assignment from the constructor. A wildcard import, a relative
   import, or a shadowed name refuses.
3. **Closed surface** — the module does not wildcard-import or define ``__getattr__``;
   the class defines no dynamic attribute hook; the signature has no ``@overload`` set.
   Absence from a surface you cannot enumerate is not absence.
4. **Symbol absent** — ``WheelSurface.resolve`` answered ``absent``, which it only does
   for a closed module that was successfully extracted.

Everything else becomes a ``CoverageIssue`` — a named, specific reason we could not
answer. That keeps the rule's silence honest: "no finding" never means "checked and
clean" when the analyzer says it could not look.

Non-blocking by construction: the category is ``api_usage``, which is not in
``checks.BLOCKABLE_CATEGORIES``. Gate G3 measures precision before that can change.
"""

from __future__ import annotations

import asyncio
import ast
import sys
from dataclasses import dataclass, field
from typing import Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

from app.sdk_index import (
    FunctionSignature,
    PinResolution,
    PinnedDistribution,
    SurfaceUnavailable,
    WheelSurface,
    pins_from_files,
)

from .base import Confidence, Evidence, Finding, Witness, report_coverage_issue

RULE_ID = "SQG011"

# A scan never downloads more than this many wheels. Each is a verified 1–5 MB fetch;
# the cap keeps a 400-dependency repository from turning one scan into a mirror. The
# distributions left out are named in a coverage issue, never silently dropped.
MAX_DISTRIBUTIONS = 25

# Exception names that mark an import as an optional-dependency fallback. An import
# inside such a ``try`` is *expected* to fail on one path, so absence there is not a
# defect — refusing is the only correct answer.
_IMPORT_FAILURES = frozenset(
    {"ImportError", "ModuleNotFoundError", "Exception", "BaseException"}
)

# Exception names that make a CALL tolerant. Flask's tests carry
# ``try: runner = CliRunner(mix_stderr=False) except (DeprecationWarning,
# TypeError): runner = CliRunner()`` — a deliberate probe for an option that a newer
# click removed. The call is *expected* to raise, so a keyword claim about it is
# unsound (Gate G3, 2026-12-03, three false accusations against flask).
_TOLERANT_EXCEPTIONS = frozenset({"TypeError", "AttributeError", "Exception", "BaseException"})

# Source roots stripped before deciding whether an import names the repository's own
# code. Over-detecting a local root only silences a check, never invents one.
_SOURCE_ROOTS = frozenset({"src", "lib", "python", "packages", "apps", "modules"})

# `import os` is not a claim about a wheel. `sys.stdlib_module_names` is the runtime's
# own list — derived, not a hand-kept denylist — and `_`-prefixed roots are private
# helper modules that a repository shadows or ships itself.
_STDLIB = frozenset(getattr(sys, "stdlib_module_names", ())) | frozenset({"__future__"})


def _is_stdlib(root: str) -> bool:
    return root in _STDLIB or root.startswith("_")


@dataclass(frozen=True)
class ImportBinding:
    """One name bound by one import statement, with the context that gates it."""

    path: str
    line: int
    module: str          # the module named in the statement
    local: str           # the name this statement binds in its scope
    original: str        # the name inside `module`; "" for a plain `import`
    optional: bool       # inside `try: ... except ImportError`


@dataclass(frozen=True)
class TypeBinding:
    """What a local name is, when the code says so unambiguously.

    The distinction between ``class`` and ``instance`` is load-bearing, and getting it
    wrong produced 22 false accusations in Gate G3 (pytest's
    ``hookspec = HookspecMarker("pytest")``, then ``@hookspec(firstresult=True)``):
    a variable bound to an instance is NOT the class. Calling it invokes
    ``__call__``; only calling the imported class name itself invokes ``__init__``.
    """

    wheel: str           # normalized distribution name: the surface key
    module: str          # module the object lives in
    kind: str            # class | instance | function | module | method
    name: str = ""       # class, function or method name; "" for a module binding
    owner: str = ""      # for a method: the class that declares it


@dataclass
class _Surfaces:
    """Loaded surfaces, plus the distributions that could not be loaded."""

    by_wheel: Dict[str, WheelSurface] = field(default_factory=dict)
    unavailable: Dict[str, SurfaceUnavailable] = field(default_factory=dict)

    def get(self, wheel: str) -> Optional[WheelSurface]:
        return self.by_wheel.get(wheel)


@dataclass
class _Skipped:
    """Everything the analyzer deliberately did not judge, gathered for disclosure."""

    unpinned: Set[str] = field(default_factory=set)
    optional: Set[str] = field(default_factory=set)
    open_surfaces: Dict[str, str] = field(default_factory=dict)
    missing_modules: Set[str] = field(default_factory=set)
    # A surface that declares a MODULE-LEVEL callable whose first parameter is `self`.
    # That cannot be a module function: the extractor captured a method (or a metaclass
    # hook), so the signature describes a different callable than the one being called.
    method_shaped: Dict[str, str] = field(default_factory=dict)
    unresolved_calls: int = 0
    tolerant_calls: int = 0
    # Reach counters. They exist so a measurement run (Gate G3) can report how much of
    # the domain was actually judged without re-implementing this walk — the number a
    # precision claim rests on. They are never used to decide a finding.
    import_sites: int = 0
    judged_calls: int = 0
    judged_keywords: int = 0


# ---------------------------------------------------------------------------------
# AST collection
# ---------------------------------------------------------------------------------


def _dotted_name(node: Optional[ast.AST]) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value  # a quoted forward reference
    return ""


def _dotted_chain(node: ast.AST) -> Optional[List[str]]:
    """``a.b.c`` -> ["a", "b", "c"]; None for anything but names/attributes."""
    parts: List[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if not isinstance(current, ast.Name):
        return None
    parts.append(current.id)
    return list(reversed(parts))


def _catches(handler: ast.ExceptHandler, names: frozenset) -> bool:
    """True when this handler catches one of `names` (a bare except catches all)."""
    if handler.type is None:
        return True
    nodes = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    for node in nodes:
        name = _dotted_name(node)
        if name and name.rsplit(".", 1)[-1] in names:
            return True
    return False


def _catches_import_failure(handler: ast.ExceptHandler) -> bool:
    return _catches(handler, _IMPORT_FAILURES)


def _tolerant_calls(tree: ast.Module) -> Set[int]:
    """Ids of Call nodes whose enclosing ``try`` expects the call to fail."""
    guarded: Set[int] = set()

    def visit(node: ast.AST, tolerant: bool) -> None:
        if isinstance(node, ast.Try):
            inner = tolerant or any(
                _catches(handler, _TOLERANT_EXCEPTIONS) for handler in node.handlers
            )
            for statement in node.body:
                visit(statement, inner)
            for handler in node.handlers:
                for statement in handler.body:
                    visit(statement, tolerant)
            for statement in list(node.orelse) + list(node.finalbody):
                visit(statement, tolerant)
            return
        if tolerant and isinstance(node, ast.Call):
            guarded.add(id(node))
        for child in ast.iter_child_nodes(node):
            visit(child, tolerant)

    visit(tree, False)
    return guarded


def _collect_imports(tree: ast.Module, path: str) -> List[ImportBinding]:
    """Every import in the file, tagged with whether an ImportError is expected.

    Imports inside a ``try`` whose handlers catch ImportError are optional-dependency
    fallbacks. Imports inside ``if TYPE_CHECKING`` are NOT optional: a type checker
    still resolves them, so they stay judgeable.
    """
    bindings: List[ImportBinding] = []

    def visit(node: ast.AST, optional: bool) -> None:
        # Check the node ITSELF before descending: a statement passed in directly (the
        # body of a try, the body of a function) is otherwise never inspected, and an
        # optional import at module level was the first shape that proved it.
        if isinstance(node, ast.ImportFrom):
            if node.level or node.module == "__future__":
                return
            for alias in node.names:
                if alias.name == "*":
                    continue  # wildcard names are unknowable by construction
                bindings.append(ImportBinding(
                    path=path, line=node.lineno, module=node.module or "",
                    local=alias.asname or alias.name, original=alias.name,
                    optional=optional,
                ))
            return
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                bindings.append(ImportBinding(
                    path=path, line=node.lineno, module=alias.name,
                    local=local, original="", optional=optional,
                ))
            return
        if isinstance(node, ast.Try):
            protected = optional or any(
                _catches_import_failure(handler) for handler in node.handlers
            )
            for statement in node.body:
                visit(statement, protected)
            for handler in node.handlers:
                for statement in handler.body:
                    visit(statement, optional)
            for statement in list(node.orelse) + list(node.finalbody):
                visit(statement, optional)
            return
        for child in ast.iter_child_nodes(node):
            visit(child, optional)

    for statement in tree.body:
        visit(statement, False)
    return bindings


def _local_module_roots(files: Mapping[str, str]) -> Set[str]:
    """Top-level names the repository itself defines.

    ``from datetime import ...`` inside a repo that ships ``datetime/`` is not a claim
    about a wheel. Without this, scanning a library's own repository would compare its
    source against the published surface of an older release.
    """
    roots: Set[str] = set()
    for path in files:
        parts = path.replace("\\", "/").split("/")
        if len(parts) > 1 and parts[0].lower() in _SOURCE_ROOTS:
            parts = parts[1:]
        if not parts:
            continue
        if len(parts) == 1 and parts[0].endswith(".py"):
            stem = parts[0][:-3]
            if stem.isidentifier():
                roots.add(stem)
            continue
        if parts[0].isidentifier():
            roots.add(parts[0])
    return roots


def _parse_python(
    files: Mapping[str, str], added_by_file: Mapping[str, Iterable]
) -> Tuple[Dict[str, ast.Module], Dict[str, List[str]], Set[Tuple[str, int]], Dict[str, str]]:
    """Parse every Python file; also return the (path, line) set that is in the change."""
    trees: Dict[str, ast.Module] = {}
    sources: Dict[str, List[str]] = {}
    failures: Dict[str, str] = {}
    changed: Set[Tuple[str, int]] = set()
    for path, content in files.items():
        if not path.lower().endswith((".py", ".pyi")):
            continue
        try:
            trees[path] = ast.parse(content, filename=path)
        except (SyntaxError, ValueError) as exc:
            failures[path] = str(exc)[:160]
            continue
        sources[path] = content.splitlines()
        for entry in added_by_file.get(path, ()):
            try:
                changed.add((path, int(entry[0])))
            except (TypeError, ValueError, IndexError):
                continue
    return trees, sources, changed, failures


# ---------------------------------------------------------------------------------
# binding resolution
# ---------------------------------------------------------------------------------


def _binding_from_annotation(
    annotation: Optional[ast.AST], env: Mapping[str, TypeBinding], surfaces: _Surfaces
) -> Optional[TypeBinding]:
    """A parameter or variable annotation, resolved through the module environment."""
    name = _dotted_name(annotation)
    if not name:
        return None
    parts = name.split(".")
    head = env.get(parts[0])
    if head is None:
        return None
    if len(parts) == 1:
        return (
            TypeBinding(head.wheel, head.module, "instance", head.name)
            if head.kind in ("class", "instance")
            else None
        )
    surface = surfaces.get(head.wheel)
    if surface is None or head.kind != "module":
        return None
    module = ".".join(parts[:-1])
    resolution = surface.resolve(module, parts[-1])
    if resolution.cls is not None:
        return TypeBinding(head.wheel, resolution.module, "instance", resolution.name)
    return None


def _statement_bindings(
    statements: Sequence[ast.stmt],
    inherited: Mapping[str, TypeBinding],
    surfaces: _Surfaces,
) -> Dict[str, TypeBinding]:
    """Names this scope makes reachable through annotations and assignments."""
    env = dict(inherited)
    for statement in statements:
        if isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name):
            binding = _binding_from_annotation(statement.annotation, env, surfaces)
            if binding is None and isinstance(statement.value, ast.Call):
                resolved = _resolve_callee(statement.value, env, surfaces)
                if resolved is not None and resolved[1].kind == "class":
                    binding = _rebind_as_instance(resolved[1])
            if binding is not None:
                env[statement.target.id] = binding
        elif isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Call):
            resolved = _resolve_callee(statement.value, env, surfaces)
            if resolved is not None and resolved[1].kind == "class":
                instance = _rebind_as_instance(resolved[1])
                for target in statement.targets:
                    if isinstance(target, ast.Name):
                        env[target.id] = instance
    return env


def _rebind_as_instance(binding: TypeBinding) -> TypeBinding:
    """``x = Class(...)`` binds an INSTANCE. Calling ``x(...)`` goes to ``__call__``,
    never to ``__init__`` — conflating the two is the Gate G3 pytest defect."""
    return TypeBinding(binding.wheel, binding.module, "instance", binding.name)


def _argument_bindings(
    node: ast.AST, module_env: Mapping[str, TypeBinding], surfaces: _Surfaces
) -> Dict[str, TypeBinding]:
    """Parameter annotations: ``def f(client: anthropic.Anthropic)``."""
    env: Dict[str, TypeBinding] = {}
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return env
    args = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
    for argument in args:
        binding = _binding_from_annotation(argument.annotation, module_env, surfaces)
        if binding is not None:
            env[argument.arg] = binding
    return env


def _resolve_callee(
    call: ast.Call, env: Mapping[str, TypeBinding], surfaces: _Surfaces
) -> Optional[Tuple[str, TypeBinding, str]]:
    """Resolve a call's callee: (display, binding, kind). None means refuse."""
    chain = _dotted_chain(call.func)
    if not chain:
        return None
    head = env.get(chain[0])
    if head is None:
        return None
    surface = surfaces.get(head.wheel)
    if surface is None:
        return None

    if head.kind == "module":
        module = head.module
        for part in chain[1:-1]:
            module = f"{module}.{part}"
            if not surface.has_module(module):
                return None
        resolution = surface.resolve(module, chain[-1])
        display = ".".join(chain)
        if resolution.cls is not None:
            return display, TypeBinding(
                head.wheel, resolution.module, "class", resolution.name
            ), "class"
        if resolution.func is not None:
            return display, TypeBinding(
                head.wheel, resolution.module, "function", resolution.name
            ), "function"
        return None

    if head.kind == "class":
        if len(chain) == 1:
            # `Client(...)` — the constructor is the callee, not an attribute of it.
            return chain[0], head, "class"
        if len(chain) == 2:
            if surface.class_method(head.module, head.name, chain[1]) is None:
                return None
            return ".".join(chain), TypeBinding(
                head.wheel, head.module, "method", chain[1], owner=head.name
            ), "method"
        if len(chain) == 3:
            attribute = surface.attribute_class(head.module, head.name, chain[1])
            if attribute is None:
                return None
            method_module, method_class = attribute
            if surface.class_method(method_module, method_class, chain[2]) is None:
                return None
            return ".".join(chain), TypeBinding(
                head.wheel, method_module, "method", chain[2], owner=method_class
            ), "method"
        return None

    if head.kind == "instance":
        if len(chain) == 1:
            # Calling an instance goes through `__call__`, NOT the constructor.
            if surface.class_method(head.module, head.name, "__call__") is None:
                return None
            return chain[0], TypeBinding(
                head.wheel, head.module, "instance_call", "__call__", owner=head.name
            ), "instance_call"
        if len(chain) == 2:
            if surface.class_method(head.module, head.name, chain[1]) is None:
                return None
            return ".".join(chain), TypeBinding(
                head.wheel, head.module, "method", chain[1], owner=head.name
            ), "method"
        if len(chain) == 3:
            attribute = surface.attribute_class(head.module, head.name, chain[1])
            if attribute is None:
                return None
            method_module, method_class = attribute
            if surface.class_method(method_module, method_class, chain[2]) is None:
                return None
            return ".".join(chain), TypeBinding(
                head.wheel, method_module, "method", chain[2], owner=method_class
            ), "method"
        return None

    if head.kind == "method" and len(chain) == 1:
        # A method's return type is not modelled, so nothing to resolve further.
        return None

    if head.kind == "function" and len(chain) == 1:
        return chain[0], head, "function"
    return None


def _signature_for(
    kind: str, binding: TypeBinding, surfaces: _Surfaces, skipped: "_Skipped"
) -> Optional[FunctionSignature]:
    surface = surfaces.get(binding.wheel)
    if surface is None:
        return None
    if kind == "class":
        module = surface.module(binding.module)
        cls = module.classes.get(binding.name) if module else None
        if cls is None or cls.has_dynamic_attrs:
            return None
        return cls.init
    if kind == "function":
        module = surface.module(binding.module)
        signature = module.functions.get(binding.name) if module else None
        # A module-level function cannot take `self` first. When the recorded first
        # parameter IS `self`, the extractor captured a method or a metaclass hook, so
        # the signature belongs to a different callable than the one at the call site —
        # judging its keywords accuses working code.
        #
        # This is the defect the Gate G3 re-run found on 2026-12-04:
        # `TypedDict("Name", {...}, total=False)` is valid (the metaclass `__call__`
        # takes `total`), the typing-extensions surface recorded `TypedDict` as a
        # function `(self, args)`, and fourteen valid calls in openai-python were
        # reported as TypeErrors. Refusing is the only honest answer — the callable's
        # real signature is not in the surface. Written as a property of the SURFACE,
        # not a list of libraries, so any extraction artefact of this shape is refused.
        if signature is not None and signature.params[:1] == ("self",):
            skipped.method_shaped.setdefault(
                f"{binding.wheel}.{binding.name}",
                f"'{binding.name}' in {binding.wheel} is recorded as a module function "
                "whose first parameter is 'self'",
            )
            return None
        return signature
    if kind == "method":
        return surface.class_method(binding.module, binding.owner, binding.name)
    if kind == "instance_call":
        return surface.class_method(binding.module, binding.owner, "__call__")
    return None


def _walk_scope(nodes: Sequence[ast.AST]) -> Iterator[ast.AST]:
    """Nodes in this scope only — a nested function body has its own environment."""
    stack: List[ast.AST] = list(nodes)
    while stack:
        node = stack.pop()
        yield node
        for child in ast.iter_child_nodes(node):
            if isinstance(
                child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
            ):
                continue
            stack.append(child)


def _module_env(
    tree: ast.Module, path: str, pins: PinResolution,
    surfaces: _Surfaces, local_roots: Set[str],
) -> Dict[str, TypeBinding]:
    """Bindings module-level imports carry into every function scope."""
    env: Dict[str, TypeBinding] = {}
    for binding in _collect_imports(tree, path):
        root = binding.module.split(".")[0]
        pin = pins.get(root)
        if pin is None or root in local_roots:
            continue
        if not binding.original:
            env[binding.local] = TypeBinding(pin.name, binding.module, "module")
            continue
        if binding.optional:
            continue
        surface = surfaces.get(pin.name)
        if surface is None:
            continue
        resolution = surface.resolve(binding.module, binding.original)
        if resolution.cls is not None:
            env[binding.local] = TypeBinding(
                pin.name, resolution.module, "class", resolution.name
            )
        elif resolution.func is not None:
            env[binding.local] = TypeBinding(
                pin.name, resolution.module, "function", resolution.name
            )
    return env


# ---------------------------------------------------------------------------------
# findings
# ---------------------------------------------------------------------------------


def _finding(
    *,
    path: str,
    line: int,
    message: str,
    snippet: str,
    surface: WheelSurface,
    observed: str,
    input_class: str,
) -> Finding:
    return Finding(
        category="api_usage",
        confidence=Confidence.CERTAIN,
        block_eligible=False,
        file_path=path,
        line_start=max(1, line),
        line_end=max(1, line),
        message=message,
        evidence=Evidence(snippet=snippet or path),
        tool="pypi-wheel",
        rule_id=RULE_ID,
        # The wheel's own declared surface is the substrate; the digest is the witness.
        context_engine="wheel_ast",
        witness=Witness(
            kind="wheel_signature",
            authority=surface.wheel_url or f"{surface.distribution}=={surface.version}",
            observed=observed,
            digest=surface.wheel_sha256[:16],
        ),
        input_class=input_class,
        limitations=[
            "does not model a wildcard import, module __getattr__, or attributes "
            "assigned at runtime",
            "the pin is read from a lockfile; another environment may install a "
            "different version",
        ],
    )


def _snippet(sources: Mapping[str, List[str]], path: str, line: int) -> str:
    lines = sources.get(path, [])
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()
    return path


def _import_findings(
    path: str,
    bindings: Sequence[ImportBinding],
    pins: PinResolution,
    surfaces: _Surfaces,
    local_roots: Set[str],
    changed: Set[Tuple[str, int]],
    sources: Mapping[str, List[str]],
    skipped: _Skipped,
) -> List[Finding]:
    """Judge ``from pkg import name`` against the wheel's declared namespace."""
    findings: List[Finding] = []
    for binding in bindings:
        root = binding.module.split(".")[0]
        skipped.import_sites += 1
        if root in local_roots or _is_stdlib(root):
            continue
        pin = pins.get(root)
        if pin is None:
            if binding.original:
                skipped.unpinned.add(root)
            continue
        if binding.optional:
            skipped.optional.add(root)
            continue
        if not binding.original:
            continue  # `import pkg.sub`: module existence is not this rule's claim
        surface = surfaces.get(pin.name)
        if surface is None:
            continue
        if not surface.has_module(binding.module):
            skipped.missing_modules.add(binding.module)
            continue
        resolution = surface.resolve(binding.module, binding.original)
        if resolution.kind == "open":
            skipped.open_surfaces.setdefault(
                pin.name, f"'{binding.module}' has a wildcard import or __getattr__"
            )
            continue
        if resolution.kind != "absent":
            continue
        if (path, binding.line) not in changed:
            continue
        findings.append(_finding(
            path=path, line=binding.line,
            message=(
                f"'{binding.original}' is not declared by {binding.module} in "
                f"{pin.name}=={pin.version} (pinned in {pin.source_path}); the import "
                "raises ImportError"
            ),
            snippet=_snippet(sources, path, binding.line),
            surface=surface,
            observed=(
                f"module '{binding.module}' of {pin.name}=={pin.version} declares no "
                f"symbol '{binding.original}'"
            ),
            input_class="python_import_symbol",
        ))
    return findings


def _call_findings(
    path: str,
    tree: ast.Module,
    pins: PinResolution,
    surfaces: _Surfaces,
    local_roots: Set[str],
    changed: Set[Tuple[str, int]],
    sources: Mapping[str, List[str]],
    skipped: _Skipped,
) -> List[Finding]:
    """Judge keyword arguments at every call site whose callee we could resolve."""
    module_env = _module_env(tree, path, pins, surfaces, local_roots)
    guarded = _tolerant_calls(tree)
    scopes: List[Tuple[Optional[ast.AST], Sequence[ast.stmt]]] = [(None, tree.body)]
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scopes.append((node, node.body))

    findings: List[Finding] = []
    seen: Set[Tuple[str, int, str, str]] = set()
    for scope_node, body in scopes:
        env = _statement_bindings(body, module_env, surfaces)
        if scope_node is not None:
            env.update(_argument_bindings(scope_node, module_env, surfaces))
        for node in _walk_scope(body):
            if not isinstance(node, ast.Call):
                continue
            if id(node) in guarded:
                skipped.tolerant_calls += 1
                continue
            if any(isinstance(argument, ast.Starred) for argument in node.args):
                continue  # positional unpacking makes the call shape unknowable
            keywords = [
                (keyword.arg, keyword.lineno)
                for keyword in node.keywords
                if keyword.arg is not None
            ]
            if not keywords:
                continue
            resolved = _resolve_callee(node, env, surfaces)
            if resolved is None:
                skipped.unresolved_calls += 1
                continue
            display, binding, kind = resolved
            signature = _signature_for(kind, binding, surfaces, skipped)
            if signature is None:
                continue
            surface = surfaces.get(binding.wheel)
            if surface is None:
                continue
            skipped.judged_calls += 1
            skipped.judged_keywords += len(keywords)
            for argument, keyword_line in keywords:
                verdict = signature.judge_kwarg(argument)
                if verdict == "present":
                    continue
                if verdict == "open":
                    skipped.open_surfaces.setdefault(
                        binding.wheel, f"'{display}' has an open signature"
                    )
                    continue
                key = (path, keyword_line, display, argument)
                if key in seen or (path, keyword_line) not in changed:
                    continue
                seen.add(key)
                pin = pins.get(binding.wheel)
                source = pin.source_path if pin else "the lockfile"
                findings.append(_finding(
                    path=path, line=keyword_line,
                    message=(
                        f"'{argument}' is not a keyword argument of '{display}' in "
                        f"{binding.wheel}=={surface.version} (pinned in {source}); the "
                        "call raises TypeError"
                    ),
                    snippet=_snippet(sources, path, keyword_line),
                    surface=surface,
                    observed=(
                        f"{display} accepts "
                        f"{sorted(signature.accepted_keywords)!r} and does not accept "
                        f"'{argument}'"
                    ),
                    input_class=f"python_{kind}_kwarg",
                ))
    return findings


# ---------------------------------------------------------------------------------
# the runner
# ---------------------------------------------------------------------------------


def _disclose(repo_context: dict, skipped: _Skipped, resolution) -> None:
    """Name every part of the domain this run could not answer."""
    if resolution.parse_failures:
        paths = ", ".join(sorted(resolution.parse_failures)[:5])
        report_coverage_issue(
            repo_context, "sqg011_lockfile_parse_failed",
            f"lockfile(s) could not be parsed, so their pins are unknown: {paths}",
            tuple(sorted(resolution.parse_failures)[:10]),
        )
    if resolution.unresolved:
        report_coverage_issue(
            repo_context, "sqg011_unresolved_pins",
            f"{resolution.unresolved} declared dependency(ies) have no exact version, "
            "so their installed surface is unknown",
        )
    if skipped.unpinned:
        names = ", ".join(sorted(skipped.unpinned)[:8])
        report_coverage_issue(
            repo_context, "sqg011_unpinned_imports",
            f"import root(s) with no exact pin were not judged: {names}",
            tuple(sorted(skipped.unpinned)[:10]),
        )
    if skipped.optional:
        names = ", ".join(sorted(skipped.optional)[:8])
        report_coverage_issue(
            repo_context, "sqg011_optional_imports",
            f"import(s) inside try/except ImportError are allowed to be absent and "
            f"were not judged: {names}",
            tuple(sorted(skipped.optional)[:10]),
        )
    if skipped.open_surfaces:
        names = ", ".join(sorted(skipped.open_surfaces)[:8])
        report_coverage_issue(
            repo_context, "sqg011_open_surface",
            f"closed-world check refused for open surface(s): {names}",
        )
    if skipped.missing_modules:
        names = ", ".join(sorted(skipped.missing_modules)[:8])
        report_coverage_issue(
            repo_context, "sqg011_module_not_extracted",
            f"module(s) named by an import were not in the wheel: {names}",
            tuple(sorted(skipped.missing_modules)[:10]),
        )
    if skipped.method_shaped:
        names = ", ".join(sorted(skipped.method_shaped)[:8])
        report_coverage_issue(
            repo_context, "sqg011_method_shaped_signature",
            f"signature(s) could not be judged because the surface records a "
            f"module-level callable taking 'self' (a method or metaclass hook was "
            f"captured, so the real signature is unknown): {names}",
            tuple(sorted(skipped.method_shaped)[:10]),
        )
    if skipped.tolerant_calls:
        report_coverage_issue(
            repo_context, "sqg011_tolerant_calls",
            f"{skipped.tolerant_calls} call(s) sit inside a try that expects "
            "TypeError/AttributeError, so their arguments were not judged",
        )


async def check_sdk_hallucinations(diff: str, repo_context: dict) -> List[Finding]:
    """Verify imports and keyword arguments against the exact pinned wheel surface."""
    files = repo_context.get("files")
    if not isinstance(files, Mapping) or not files:
        return []
    added_by_file = repo_context.get("added_by_file")
    added: Mapping[str, Iterable] = (
        added_by_file if isinstance(added_by_file, Mapping) else {}
    )

    resolution = pins_from_files(files)
    trees, sources, changed, failures = _parse_python(files, added)
    if failures:
        paths = ", ".join(sorted(failures)[:5])
        report_coverage_issue(
            repo_context, "sqg011_python_parse_failed",
            f"{len(failures)} Python file(s) could not be parsed and were not checked: {paths}",
            tuple(sorted(failures)[:10]),
        )
    if not trees:
        return []

    local_roots = _local_module_roots(files)
    imports_by_file = {path: _collect_imports(tree, path) for path, tree in trees.items()}
    external_imports = {
        binding.module.split(".")[0]
        for bindings in imports_by_file.values()
        for binding in bindings
        if binding.original
        and binding.module
        and binding.module.split(".")[0] not in local_roots
        and not _is_stdlib(binding.module.split(".")[0])
    }
    if not resolution.pins:
        # Only a repo that imports something checkable is short of an answer. A file
        # with no external import has nothing this rule could have judged, and saying
        # "unsupported" there would be as wrong as claiming a pass.
        if external_imports:
            report_coverage_issue(
                repo_context, "sqg011_no_exact_pins",
                "no lockfile or exact `==` requirement was found, so no installed SDK "
                f"version is known; {len(external_imports)} imported package(s) could "
                "not be resolved",
            )
        return []

    needed: Dict[str, PinnedDistribution] = {}
    external_roots: Set[str] = set()
    for bindings in imports_by_file.values():
        for binding in bindings:
            # A plain `import pkg` has no symbol to judge, but it is how the module
            # binding a call is resolved through arrives — so its surface is still
            # needed. Requiring `original` here silently disabled every attribute call.
            if binding.optional:
                continue
            root = binding.module.split(".")[0]
            if root in local_roots or _is_stdlib(root):
                continue
            external_roots.add(root)
            pin = resolution.get(root)
            if pin is not None:
                needed[pin.name] = pin

    considered = len(needed)

    capped = sorted(needed)
    if len(capped) > MAX_DISTRIBUTIONS:
        dropped = capped[MAX_DISTRIBUTIONS:]
        for name in dropped:
            needed.pop(name, None)
        report_coverage_issue(
            repo_context, "sqg011_distribution_cap",
            f"{len(dropped)} pinned distribution(s) were not resolved because the "
            f"per-scan cap is {MAX_DISTRIBUTIONS}: {', '.join(dropped[:8])}",
            tuple(dropped[:10]),
        )

    surfaces = _Surfaces()
    fetch = repo_context.get("fetch_sdk_surface")
    if fetch is None:
        report_coverage_issue(
            repo_context, "sqg011_no_boundary",
            "no wheel-surface boundary was injected, so no pin could be resolved",
        )
        return []
    if needed:
        results = await asyncio.gather(
            *(fetch(pin.name, pin.version) for pin in needed.values()),
            return_exceptions=True,
        )
        for pin, result in zip(needed.values(), results):
            if isinstance(result, WheelSurface):
                surfaces.by_wheel[pin.name] = result
            elif isinstance(result, SurfaceUnavailable):
                surfaces.unavailable[pin.name] = result
            else:
                surfaces.unavailable[pin.name] = SurfaceUnavailable(
                    "sqg011_surface_error", f"surface resolution raised: {result!r}"[:200]
                )
        for name, reason in sorted(surfaces.unavailable.items()):
            pin = needed[name]
            report_coverage_issue(
                repo_context, f"sqg011_surface_unavailable:{reason.code}",
                f"{name}=={pin.version}: {reason.detail}",
                (name,),
            )

    skipped = _Skipped()
    findings: List[Finding] = []
    for path, bindings in imports_by_file.items():
        findings += _import_findings(
            path, bindings, resolution, surfaces, local_roots, changed, sources,
            skipped,
        )
    for path, tree in trees.items():
        findings += _call_findings(
            path, tree, resolution, surfaces, local_roots, changed, sources,
            skipped,
        )
    _disclose(repo_context, skipped, resolution)
    stats = repo_context.get("sqg011_stats")
    if isinstance(stats, dict):
        # Telemetry for Gate G3, never an input to a decision.
        resolved_roots = sum(
            1
            for root in external_roots
            if (pin := resolution.get(root)) is not None
            and (surface := surfaces.by_wheel.get(pin.name)) is not None
            and surface.has_module(root)
        )
        stats.update({
            "python_files": len(trees),
            "import_sites": skipped.import_sites,
            "external_roots": len(external_roots),
            "roots_with_pin": sum(
                1 for root in external_roots if resolution.get(root) is not None
            ),
            "roots_resolved": resolved_roots,
            "distributions_pinned": len(resolution.pins),
            "distributions_considered": considered,
            "distributions_needed": len(needed),
            "surfaces_loaded": len(surfaces.by_wheel),
            "surfaces_unavailable": len(surfaces.unavailable),
            "unavailable_reasons": [
                f"{name}=={needed[name].version}: {reason.code}"
                for name, reason in sorted(surfaces.unavailable.items())
                if name in needed
            ][:5],
            "judged_calls": skipped.judged_calls,
            "judged_keywords": skipped.judged_keywords,
            "unresolved_calls": skipped.unresolved_calls,
            "tolerant_calls": skipped.tolerant_calls,
            "findings": len(findings),
        })
    return findings

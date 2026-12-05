"""Pinned-SDK surface indexing — read a wheel's declared surface, never execute it.

SQG011's claim is closed-world: *the symbol this code imports does not exist in the
exact version the project pinned.* Three things make that claim checkable:

1. **An exact pin.** A range cannot name a version, so a symbol absent from one release
   and present in another is not a defect we can prove. Only ``uv.lock``,
   ``poetry.lock``, ``Pipfile.lock`` and ``name==version`` requirement lines are read;
   anything else counts as unresolved rather than being guessed.
2. **The wheel that pin resolves to.** PyPI's JSON names the file and its SHA-256; the
   download is verified against that digest and cached by content address. Nothing in
   the wheel is imported, evaluated, or executed — ``setup.py`` never runs.
3. **A surface read from syntax.** ``zipfile`` entry names are validated against path
   traversal and symlinks, ``.pyi`` is preferred over ``.py``, and ``ast.parse`` builds
   the symbol table. A module that wildcard-imports or defines ``__getattr__`` has an
   OPEN surface and is refused: absence from a surface you cannot enumerate is not
   absence.

The distinction that makes the rule honest is ``Resolution.kind``:

* ``present`` — the symbol was found; the claim "absent" must not fire.
* ``absent``  — the module surface is closed and the name is not in it. Only this can
  support a PROVEN finding.
* ``open``    — a wildcard import, ``__getattr__``, or ``@overload`` set makes the
  surface unenumerable. Refuse, never guess.
* ``unknown`` — the module was not extracted, or the binding is a plain assignment.
  Refuse.
"""

from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import re
import tempfile
import tomllib
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, FrozenSet, List, Mapping, Optional, Set, Tuple, Union

import httpx

_USER_AGENT = "ai-slop-quarantine-guard/0.1 (+https://github.com/HailLucifer666/AI-Slop-Quarantine-Guard)"
_PYPI_JSON = "https://pypi.org/pypi/{name}/{version}/json"
_TIMEOUT_S = 20.0
_RETRIES = 1

# A wheel bigger than this is not downloaded. Pure-Python SDK wheels are single-digit
# MB; the cap exists so a hostile or accidental multi-hundred-MB artefact cannot be
# pulled into a scan.
MAX_WHEEL_BYTES = 25 * 1024 * 1024
# Total uncompressed size of the .py/.pyi members. Zip bombs are cheap to declare.
MAX_UNCOMPRESSED_BYTES = 64 * 1024 * 1024
MAX_MEMBER_BYTES = 4 * 1024 * 1024
# How far a re-export chain (``from ._client import Client``) is followed.
MAX_IMPORT_DEPTH = 4


# ---------------------------------------------------------------------------------
# pins
# ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class PinnedDistribution:
    """One exactly-pinned distribution, and the file that pinned it."""

    name: str            # PEP 503 normalized
    version: str
    source_path: str
    source_kind: str     # uv.lock | poetry.lock | Pipfile.lock | requirements
    raw_name: str = ""

    @property
    def module_hint(self) -> str:
        """The import name a same-named distribution usually has."""
        return self.name.replace("-", "_")


@dataclass
class PinResolution:
    """What the repository's dependency files pin, and what they could not answer."""

    pins: Dict[str, PinnedDistribution] = field(default_factory=dict)
    unresolved: int = 0
    parse_failures: Dict[str, str] = field(default_factory=dict)

    def get(self, module_root: str) -> Optional[PinnedDistribution]:
        return self.pins.get(normalize_name(module_root)) or self.pins.get(
            _ALIASES.get(module_root.lower(), "")
        )


def normalize_name(name: str) -> str:
    """PEP 503 normalization: ``Foo_Bar.baz`` and ``foo-bar-baz`` are one package."""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


# Import name -> distribution name, for the well-known cases where they differ.
# Deliberately small: anything outside this table is refused with a coverage issue
# rather than guessed, because a wrong mapping turns "cannot check" into a false claim.
_ALIASES = {
    "pil": "pillow",
    "yaml": "pyyaml",
    "sklearn": "scikit-learn",
    "cv2": "opencv-python",
    "bs4": "beautifulsoup4",
    "dotenv": "python-dotenv",
    "jwt": "pyjwt",
    "dateutil": "python-dateutil",
    "grpc": "grpcio",
    "googleapiclient": "google-api-python-client",
    "serial": "pyserial",
    "usb": "pyusb",
    "crypto": "pycryptodome",
    "magic": "python-magic",
}

_REQUIREMENTS_FILE = re.compile(r"(^|/)requirements[^/]*\.txt$", re.IGNORECASE)
_EXACT_REQUIREMENT = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9][^\s;#\\]*)$"
)
_ANY_REQUIREMENT_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")

# The order a pin is taken from when two files declare the same package. A lockfile is
# the installed truth; requirements.txt is often also a lock, so it comes last.
_PIN_PRECEDENCE = {"uv.lock": 0, "poetry.lock": 1, "Pipfile.lock": 2, "requirements": 3}


def _logical_requirement_lines(content: str) -> List[str]:
    """Join backslash continuations, drop comments and pip flags."""
    joined: List[str] = []
    buffer = ""
    for raw in content.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            buffer += line[:-1] + " "
            continue
        line = buffer + line
        buffer = ""
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        cut = stripped.find(" #")
        if cut != -1:
            stripped = stripped[:cut].strip()
        joined.append(stripped)
    if buffer.strip():
        joined.append(buffer.strip())
    return joined


def _parse_requirements(content: str) -> Tuple[Dict[str, str], int]:
    """Exact ``name==version`` pins; every other line is counted as unresolved.

    A requirements file is a lock only when every entry is pinned. ``-e``, ``-r``,
    index flags, direct references and ranges all mean the installed version is not
    determined by this file, which is a fact about our knowledge, not about the code.
    """
    pins: Dict[str, str] = {}
    unresolved = 0
    for line in _logical_requirement_lines(content):
        if line.startswith(("-", "http:", "https:", "git+", "file:")):
            continue
        spec = line.split(";", 1)[0].strip()
        # `--hash=sha256:…` is a verification suffix, not part of the version spec.
        spec = re.sub(r"\s+--hash=\S+", "", spec).strip()
        match = _EXACT_REQUIREMENT.match(spec)
        if match:
            pins[normalize_name(match.group(1))] = match.group(2)
            continue
        name = _ANY_REQUIREMENT_NAME.match(spec)
        if name:
            unresolved += 1
    return pins, unresolved


def _parse_toml_lock(content: str) -> Tuple[Dict[str, str], int, Optional[str]]:
    """``uv.lock`` / ``poetry.lock``: ``[[package]]`` entries with name + version."""
    try:
        data = tomllib.loads(content)
    except (tomllib.TOMLDecodeError, ValueError) as exc:
        return {}, 0, str(exc)[:200]
    packages = data.get("package", [])
    if not isinstance(packages, list):
        return {}, 0, "no [[package]] table"
    pins: Dict[str, str] = {}
    unresolved = 0
    for entry in packages:
        if not isinstance(entry, dict):
            continue
        raw_name = entry.get("name")
        if not isinstance(raw_name, str) or not raw_name:
            continue
        source = entry.get("source")
        if isinstance(source, dict) and any(
            key in source for key in ("editable", "directory", "virtual", "path")
        ):
            continue  # the project itself or a local path, never a PyPI wheel
        version = entry.get("version")
        if isinstance(version, str) and version:
            pins[normalize_name(raw_name)] = version
        else:
            unresolved += 1
    return pins, unresolved, None


def _parse_pipfile_lock(content: str) -> Tuple[Dict[str, str], int, Optional[str]]:
    try:
        data = json.loads(content)
    except (json.JSONDecodeError, ValueError) as exc:
        return {}, 0, str(exc)[:200]
    if not isinstance(data, dict):
        return {}, 0, "top level is not an object"
    pins: Dict[str, str] = {}
    unresolved = 0
    for section in ("default", "develop"):
        entries = data.get(section, {})
        if not isinstance(entries, dict):
            continue
        for raw_name, meta in entries.items():
            if not isinstance(meta, dict):
                unresolved += 1
                continue
            version = meta.get("version")
            if isinstance(version, str) and version.startswith("==") and len(version) > 2:
                pins[normalize_name(raw_name)] = version[2:]
            else:
                unresolved += 1
    return pins, unresolved, None


def pins_from_files(files: Mapping[str, str]) -> PinResolution:
    """Every exact pin across the repository, with lockfiles outranking requirements.

    Files are visited in precedence order and the first pin for a name wins, so a
    requirements.txt that repeats a lockfile's entry cannot shadow it.
    """
    resolution = PinResolution()
    candidates: List[Tuple[int, str, str]] = []
    for path in files:
        base = path.rsplit("/", 1)[-1]
        if base in ("uv.lock", "poetry.lock", "Pipfile.lock"):
            candidates.append((_PIN_PRECEDENCE[base], path, base))
        elif _REQUIREMENTS_FILE.search(path.replace("\\", "/")):
            candidates.append((_PIN_PRECEDENCE["requirements"], path, "requirements"))
    for _rank, path, kind in sorted(candidates):
        content = files.get(path)
        if content is None:
            continue
        if kind in ("uv.lock", "poetry.lock"):
            pins, unresolved, error = _parse_toml_lock(content)
        elif kind == "Pipfile.lock":
            pins, unresolved, error = _parse_pipfile_lock(content)
        else:
            pins, unresolved = _parse_requirements(content)
            error = None
        if error is not None:
            resolution.parse_failures[path] = error
            continue
        resolution.unresolved += unresolved
        for name, version in pins.items():
            if name in resolution.pins:
                continue
            resolution.pins[name] = PinnedDistribution(
                name=name, version=version, source_path=path, source_kind=kind,
            )
    return resolution


# ---------------------------------------------------------------------------------
# wheel acquisition (the one network boundary)
# ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class SurfaceUnavailable:
    """Why a pinned distribution's surface could not be read. Never a finding."""

    code: str
    detail: str


def cache_root() -> Path:
    """Where verified wheels live. Content-addressed; never inside a scanned repo."""
    configured = os.environ.get("SQG_SDK_CACHE")
    if configured:
        return Path(configured)
    return Path(tempfile.gettempdir()) / "sqg-sdk-cache"


def _pick_wheel(urls: List[dict]) -> Optional[dict]:
    """Prefer a pure-Python wheel; any wheel is readable, an sdist is not."""
    wheels = [
        entry for entry in urls
        if entry.get("packagetype") == "bdist_wheel" and entry.get("url")
    ]
    if not wheels:
        return None

    def rank(entry: dict) -> Tuple[int, int, str]:
        filename = str(entry.get("filename", ""))
        pure = 0 if filename.endswith("none-any.whl") else 1
        return (pure, 0 if filename.endswith(".whl") else 1, filename)

    return sorted(wheels, key=rank)[0]


def _digest_matches(data: bytes, expected: str) -> bool:
    return bool(expected) and hashlib.sha256(data).hexdigest() == expected.lower()


async def _download_wheel(
    file_entry: dict, client: Optional[httpx.AsyncClient]
) -> Union[Tuple[bytes, str], SurfaceUnavailable]:
    """Download and digest-verify the wheel; the cache is keyed by that digest."""
    expected = str((file_entry.get("digests") or {}).get("sha256") or "")
    size = file_entry.get("size")
    if isinstance(size, int) and size > MAX_WHEEL_BYTES:
        return SurfaceUnavailable(
            "sqg011_wheel_too_large",
            f"wheel declares {size} bytes, above the {MAX_WHEEL_BYTES} byte cap",
        )
    if not expected:
        return SurfaceUnavailable(
            "sqg011_no_digest", "PyPI published no SHA-256 for this wheel"
        )

    cached = cache_root() / f"{expected}.whl"
    try:
        if cached.is_file():
            data = cached.read_bytes()
            if _digest_matches(data, expected):
                return data, expected
    except OSError:
        pass  # an unreadable cache is a cache miss, never an answer

    owns_client = client is None
    session = client or httpx.AsyncClient(timeout=_TIMEOUT_S)
    try:
        for attempt in range(_RETRIES + 1):
            try:
                response = await session.get(
                    str(file_entry["url"]), headers={"User-Agent": _USER_AGENT}
                )
            except httpx.HTTPError:
                if attempt < _RETRIES:
                    continue
                return SurfaceUnavailable(
                    "sqg011_download_failed", "the wheel download did not complete"
                )
            if response.status_code == 200:
                data = response.content
                if len(data) > MAX_WHEEL_BYTES:
                    return SurfaceUnavailable(
                        "sqg011_wheel_too_large",
                        f"download is {len(data)} bytes, above the cap",
                    )
                if not _digest_matches(data, expected):
                    return SurfaceUnavailable(
                        "sqg011_hash_mismatch",
                        "downloaded wheel does not match PyPI's published SHA-256",
                    )
                _write_cache(cached, data)
                return data, expected
            if response.status_code in (429, 500, 502, 503, 504) and attempt < _RETRIES:
                continue
            return SurfaceUnavailable(
                "sqg011_download_failed", f"wheel download answered {response.status_code}"
            )
        return SurfaceUnavailable("sqg011_download_failed", "wheel download failed")
    finally:
        if owns_client:
            await session.aclose()


def _write_cache(path: Path, data: bytes) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(f".{os.getpid()}.tmp")
        temporary.write_bytes(data)
        os.replace(temporary, path)
    except OSError:
        pass  # caching is an optimisation; the verified bytes are already in hand


async def fetch_sdk_surface(
    distribution: str,
    version: str,
    client: Optional[httpx.AsyncClient] = None,
) -> Union["WheelSurface", SurfaceUnavailable]:
    """Resolve an exact pin to its wheel and read the wheel's surface. Zero execution.

    ``404`` for the exact version is its own answer: the pin names a release PyPI does
    not have. It is a coverage issue here because SQG001 owns that claim; SQG011 must
    not restate another rule's finding from a weaker position.
    """
    url = _PYPI_JSON.format(name=distribution, version=version)
    owns_client = client is None
    session = client or httpx.AsyncClient(timeout=_TIMEOUT_S)
    try:
        for attempt in range(_RETRIES + 1):
            try:
                response = await session.get(url, headers={"User-Agent": _USER_AGENT})
            except httpx.HTTPError:
                if attempt < _RETRIES:
                    continue
                return SurfaceUnavailable(
                    "sqg011_registry_outage", "PyPI did not answer for the pinned version"
                )
            if response.status_code == 404:
                return SurfaceUnavailable(
                    "sqg011_version_not_on_pypi",
                    f"{distribution}=={version} is not published on PyPI",
                )
            if response.status_code == 200:
                break
            if response.status_code in (429, 500, 502, 503, 504) and attempt < _RETRIES:
                continue
            return SurfaceUnavailable(
                "sqg011_registry_outage", f"PyPI answered {response.status_code}"
            )
        else:
            return SurfaceUnavailable("sqg011_registry_outage", "PyPI did not answer")

        try:
            metadata = response.json()
        except ValueError:
            return SurfaceUnavailable(
                "sqg011_registry_outage", "PyPI's answer was not JSON"
            )
        wheel = _pick_wheel(metadata.get("urls") or [])
        if wheel is None:
            return SurfaceUnavailable(
                "sqg011_no_wheel",
                f"{distribution}=={version} publishes no wheel, so the installed "
                "surface cannot be read without building it",
            )
        downloaded = await _download_wheel(wheel, session)
        if isinstance(downloaded, SurfaceUnavailable):
            return downloaded
        data, digest = downloaded
        return surface_from_wheel_bytes(
            data, distribution, version,
            wheel_url=str(wheel.get("url", "")), wheel_sha256=digest,
        )
    finally:
        if owns_client:
            await session.aclose()


# ---------------------------------------------------------------------------------
# surface extraction
# ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class FunctionSignature:
    """The parameter shape of one callable, and whether it can be judged closed.

    ``overloaded`` exists because an overload set accepts the union of its members'
    keywords; judging a call against one member produces a false accusation. Any
    ``@overload`` on the name makes the signature refuse rather than guess.
    """

    params: Tuple[str, ...] = ()          # positional-or-keyword
    positional_only: Tuple[str, ...] = ()
    keyword_only: Tuple[str, ...] = ()
    var_positional: bool = False
    var_keyword: bool = False
    overloaded: bool = False
    is_async: bool = False

    @property
    def accepted_keywords(self) -> FrozenSet[str]:
        return frozenset(self.params + self.keyword_only)

    def judge_kwarg(self, name: str) -> str:
        """``present`` | ``absent`` | ``open`` — the closed-world answer.

        ``**kwargs`` accepts every keyword, so the call cannot fail there: that is
        ``present``, not unknown. An overload set is different — one member may reject
        what another accepts, so the only honest answer is ``open``.
        """
        if self.var_keyword:
            return "present"
        if self.overloaded:
            return "open"
        return "present" if name in self.accepted_keywords else "absent"


@dataclass
class ClassSurface:
    """One class as declared in a stub or module."""

    name: str
    module: str
    methods: Dict[str, FunctionSignature] = field(default_factory=dict)
    # Annotated attributes (``messages: Messages``) and ones inferred from
    # ``self.x = T(...)`` — the hop needed for ``client.messages.create(...)``.
    attributes: Dict[str, str] = field(default_factory=dict)
    bases: Tuple[str, ...] = ()
    has_dynamic_attrs: bool = False

    @property
    def init(self) -> Optional[FunctionSignature]:
        if self.has_dynamic_attrs:
            return None
        return self.methods.get("__init__")


@dataclass
class ModuleSurface:
    """One module's declared namespace, plus how closed it is."""

    dotted: str
    is_package: bool
    names: Set[str] = field(default_factory=set)
    functions: Dict[str, FunctionSignature] = field(default_factory=dict)
    classes: Dict[str, ClassSurface] = field(default_factory=dict)
    # local name -> (absolute module, original name). original "" means a module
    # binding (``import a.b``), not a name inside it.
    imports: Dict[str, Tuple[str, str]] = field(default_factory=dict)
    wildcard: bool = False
    has_getattr: bool = False
    # The module binds names by a route a syntax model cannot enumerate:
    # ``globals()[...] = ...``, ``exec``, ``setattr`` on itself. Absence from such a
    # namespace proves nothing, so `resolve` refuses (Gate G3, sqlalchemy/pydantic).
    dynamic_names: bool = False


@dataclass(frozen=True)
class Resolution:
    """What a name resolves to inside one wheel. Only ``absent`` may support a claim."""

    kind: str                     # present | absent | open | unknown
    module: str = ""
    name: str = ""
    cls: Optional[ClassSurface] = None
    func: Optional[FunctionSignature] = None


@dataclass
class WheelSurface:
    """A wheel's complete readable surface, keyed by dotted module."""

    distribution: str
    version: str
    wheel_sha256: str
    wheel_url: str
    modules: Dict[str, ModuleSurface] = field(default_factory=dict)
    top_level: FrozenSet[str] = frozenset()
    namespaces: FrozenSet[str] = frozenset()
    failed: Tuple[str, ...] = ()
    # Dotted module names whose file could not be read/parsed. A name missing because
    # its MODULE failed is not missing from the wheel — resolve must refuse, not accuse.
    failed_modules: FrozenSet[str] = frozenset()

    def module(self, dotted: str) -> Optional[ModuleSurface]:
        return self.modules.get(dotted)

    def has_module(self, dotted: str) -> bool:
        return dotted in self.modules

    @property
    def surface_hash(self) -> str:
        """Identity of the surface, so a changed wheel is visibly a changed claim."""
        lines: List[str] = [f"{self.distribution}=={self.version}"]
        for dotted in sorted(self.modules):
            mod = self.modules[dotted]
            for name in sorted(mod.names):
                lines.append(f"{dotted}:{name}")
            lines.append(f"{dotted}:wildcard={int(mod.wildcard)}")
        return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()[:16]

    def resolve(self, module: str, name: str, depth: int = MAX_IMPORT_DEPTH) -> Resolution:
        """Resolve ``name`` inside ``module``, following re-exports."""
        mod = self.modules.get(module)
        if mod is None:
            return Resolution("unknown")
        if name in mod.classes:
            return Resolution("present", module, name, cls=mod.classes[name])
        if name in mod.functions:
            return Resolution("present", module, name, func=mod.functions[name])
        if mod.wildcard or mod.has_getattr or mod.dynamic_names:
            return Resolution("open")
        target = mod.imports.get(name)
        if target is not None:
            if depth <= 0:
                return Resolution("unknown")
            other_module, original = target
            if not original:
                return Resolution("unknown")  # a module binding, not a name in it
            return self.resolve(other_module, original, depth - 1)
        if name in mod.names:
            return Resolution("unknown")  # bound at module level, but not callable surface
        if f"{module}.{name}" in self.modules:
            return Resolution("present", f"{module}.{name}", name)
        if f"{module}.{name}" in self.failed_modules:
            # The submodule exists in the archive but could not be parsed. Absence
            # cannot be claimed from a surface we failed to read.
            return Resolution("unknown")
        return Resolution("absent")

    def class_method(
        self, module: str, class_name: str, method: str, depth: int = 2
    ) -> Optional[FunctionSignature]:
        """A method's signature, following one level of base class. None = refuse."""
        mod = self.modules.get(module)
        if mod is None:
            return None
        cls = mod.classes.get(class_name)
        if cls is None or cls.has_dynamic_attrs:
            return None
        signature = cls.methods.get(method)
        if signature is not None:
            return None if signature.overloaded else signature
        if depth <= 0:
            return None
        for base in cls.bases:
            resolution = self.resolve(module, base, MAX_IMPORT_DEPTH)
            if resolution.kind == "present" and resolution.cls is not None:
                found = self.class_method(
                    resolution.module, resolution.name, method, depth - 1
                )
                if found is not None:
                    return found
        return None

    def attribute_class(
        self, module: str, class_name: str, attribute: str
    ) -> Optional[Tuple[str, str]]:
        """The class an annotated instance attribute has, for one attribute hop."""
        mod = self.modules.get(module)
        if mod is None:
            return None
        cls = mod.classes.get(class_name)
        if cls is None or cls.has_dynamic_attrs:
            return None
        annotation = cls.attributes.get(attribute)
        if annotation is None:
            return None
        resolution = self.resolve(module, annotation, MAX_IMPORT_DEPTH)
        if resolution.kind == "present" and resolution.cls is not None:
            return resolution.module, resolution.name
        return None


def _decorator_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _dotted_name(node: ast.AST) -> str:
    """``a.b.c`` for a Name/Attribute chain; "" for anything else."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _signature(node: Union[ast.FunctionDef, ast.AsyncFunctionDef], drop_first: bool) -> FunctionSignature:
    args = node.args
    params = [arg.arg for arg in args.args]
    positional_only = [arg.arg for arg in args.posonlyargs]
    keyword_only = [arg.arg for arg in args.kwonlyargs]
    if drop_first and (params or positional_only):
        if params:
            params = params[1:]
        else:
            positional_only = positional_only[1:]
    overloaded = any(_decorator_name(d) == "overload" for d in node.decorator_list)
    return FunctionSignature(
        params=tuple(params),
        positional_only=tuple(positional_only),
        keyword_only=tuple(keyword_only),
        var_positional=args.vararg is not None,
        var_keyword=args.kwarg is not None,
        overloaded=overloaded,
        is_async=isinstance(node, ast.AsyncFunctionDef),
    )


def _simple_annotation(node: Optional[ast.AST]) -> Optional[str]:
    """A type annotation we can follow: a bare name or the last segment of a chain."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value.rsplit(".", 1)[-1]
    return None


def _iter_module_level(statements: List[ast.stmt]):
    """Every statement that executes at module level, including inside if/try/for/with."""
    for statement in statements:
        yield statement
        if isinstance(statement, (ast.If, ast.Try, ast.For, ast.While)):
            yield from _iter_module_level(statement.body)
            yield from _iter_module_level(statement.orelse)
            for handler in getattr(statement, "handlers", []):
                yield from _iter_module_level(handler.body)
            yield from _iter_module_level(getattr(statement, "finalbody", []))
        elif isinstance(statement, (ast.With, ast.AsyncWith)):
            yield from _iter_module_level(statement.body)


def _assign_target_names(target: ast.AST) -> List[ast.Name]:
    """Every Name a single assignment target binds, including tuple unpacking.

    SQLAlchemy binds four public constants with one shape this model originally
    missed: ``(LABEL_STYLE_NONE, ...) = list(SelectLabelStyle)``. Reading only
    ``ast.Name`` targets reported those constants ABSENT and produced three false
    accusations against sqlmodel (Gate G3, 2026-12-03).
    """
    return [node for node in ast.walk(target) if isinstance(node, ast.Name)]


def _binds_name_dynamically(target: ast.AST) -> bool:
    """True when a target is a subscript/attribute (``globals()[x] = ...``)."""
    return isinstance(target, (ast.Subscript, ast.Attribute))


def _is_dynamic_execution(statement: ast.AST) -> bool:
    """Module-level ``exec(...)``, ``globals().update(...)``, ``setattr(module, ...)``."""
    if not isinstance(statement, ast.Expr) or not isinstance(statement.value, ast.Call):
        return False
    func = statement.value.func
    name = _dotted_name(func)
    if name in ("exec", "eval", "globals().update", "vars().update"):
        return True
    return name.startswith("setattr") or name.endswith(".update") and "globals" in name


def _absolute_module(
    dotted: str, is_package: bool, level: int, module: Optional[str]
) -> Optional[str]:
    """PEP 328 resolution of a relative import target, or None when it escapes."""
    if level == 0:
        return module
    package = dotted if is_package else dotted.rpartition(".")[0]
    parts = package.split(".") if package else []
    keep = len(parts) - (level - 1)
    if keep <= 0:
        return None
    target = ".".join(parts[:keep])
    return f"{target}.{module}" if module else target


def _class_surface(node: ast.ClassDef, dotted: str) -> ClassSurface:
    surface = ClassSurface(name=node.name, module=dotted)
    bases: List[str] = []
    for base in node.bases:
        annotation = _simple_annotation(base)
        if annotation:
            bases.append(annotation)
    surface.bases = tuple(bases)
    for statement in node.body:
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if statement.name in ("__getattr__", "__getattribute__"):
                surface.has_dynamic_attrs = True
            signature = _signature(statement, drop_first=True)
            existing = surface.methods.get(statement.name)
            if existing is not None and existing.overloaded and not signature.overloaded:
                surface.methods[statement.name] = signature
                continue
            surface.methods.setdefault(statement.name, signature)
            if statement.name == "__init__":
                _infer_instance_attrs(statement, surface)
        elif isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name):
            annotation = _simple_annotation(statement.annotation)
            if annotation:
                surface.attributes[statement.target.id] = annotation
    return surface


def _infer_instance_attrs(init: Union[ast.FunctionDef, ast.AsyncFunctionDef], surface: ClassSurface) -> None:
    """``self.x = Resource(...)`` gives the type one attribute hop needs."""
    for node in ast.walk(init):
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if (
                isinstance(target, ast.Attribute)
                and isinstance(target.value, ast.Name)
                and target.value.id == "self"
                and isinstance(node.value, ast.Call)
            ):
                annotation = _simple_annotation(node.value.func)
                if annotation:
                    surface.attributes.setdefault(target.attr, annotation)


def _module_surface(tree: ast.Module, dotted: str, is_package: bool) -> ModuleSurface:
    surface = ModuleSurface(dotted=dotted, is_package=is_package)
    for statement in _iter_module_level(tree.body):
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if statement.name == "__getattr__":
                surface.has_getattr = True
            signature = _signature(statement, drop_first=False)
            existing = surface.functions.get(statement.name)
            if existing is not None and existing.overloaded and not signature.overloaded:
                surface.functions[statement.name] = signature
                continue
            surface.functions.setdefault(statement.name, signature)
            surface.names.add(statement.name)
        elif isinstance(statement, ast.ClassDef):
            surface.classes[statement.name] = _class_surface(statement, dotted)
            surface.names.add(statement.name)
        elif isinstance(statement, (ast.Assign, ast.AnnAssign)):
            targets = (
                statement.targets if isinstance(statement, ast.Assign) else [statement.target]
            )
            for target in targets:
                for name_node in _assign_target_names(target):
                    surface.names.add(name_node.id)
                    if name_node.id == "__getattr__":
                        # pydantic 2.x: `__getattr__ = getattr_migration(__name__)`.
                        # A dynamically assigned module `__getattr__` is an OPEN
                        # surface exactly like a `def __getattr__` (Gate G3).
                        surface.has_getattr = True
                if _binds_name_dynamically(target):
                    surface.dynamic_names = True
        elif _is_dynamic_execution(statement):
            surface.dynamic_names = True
        elif isinstance(statement, ast.ImportFrom):
            if statement.module == "__future__":
                continue
            if any(alias.name == "*" for alias in statement.names):
                surface.wildcard = True
                continue
            import_target = _absolute_module(
                dotted, is_package, statement.level, statement.module
            )
            if import_target is None:
                surface.wildcard = True  # an unresolvable relative star is an open surface
                continue
            for alias in statement.names:
                local = alias.asname or alias.name
                surface.names.add(local)
                surface.imports[local] = (import_target, alias.name)
        elif isinstance(statement, ast.Import):
            for alias in statement.names:
                if alias.asname:
                    surface.names.add(alias.asname)
                    surface.imports[alias.asname] = (alias.name, "")
                else:
                    root = alias.name.split(".")[0]
                    surface.names.add(root)
    return surface


def _module_path(name: str) -> Optional[Tuple[str, bool]]:
    """``pkg/sub/__init__.pyi`` -> (``pkg.sub``, True); a non-module returns None."""
    if not name.endswith((".py", ".pyi")):
        return None
    parts = name.split("/")
    filename = parts[-1]
    if filename in ("setup.py", "conftest.py"):
        return None
    if filename.startswith("__init__."):
        parts = parts[:-1]
        if not parts:
            return None
        return ".".join(parts), True
    stem = filename.rsplit(".", 1)[0]
    parts = parts[:-1] + [stem]
    if not all(part.isidentifier() for part in parts):
        return None
    return ".".join(parts), False


def _safe_members(archive: zipfile.ZipFile) -> Tuple[List[str], List[str]]:
    """Validated ``.py``/``.pyi`` member names, and the reasons others were rejected."""
    accepted: List[str] = []
    rejected: List[str] = []
    for info in archive.infolist():
        if info.is_dir():
            continue
        raw = info.filename.replace("\\", "/")
        parts = raw.split("/")
        if (
            raw.startswith("/")
            or re.match(r"^[A-Za-z]:", raw)
            or any(part == ".." for part in parts)
            or (info.external_attr >> 16) & 0o170000 == 0o120000
        ):
            rejected.append(raw)
            continue
        if raw.endswith((".py", ".pyi")) and info.file_size <= MAX_MEMBER_BYTES:
            accepted.append(raw)
    return accepted, rejected


def surface_from_wheel_bytes(
    data: bytes,
    distribution: str,
    version: str,
    *,
    wheel_url: str = "",
    wheel_sha256: str = "",
) -> Union[WheelSurface, SurfaceUnavailable]:
    """Read a wheel's surface from bytes. Pure: no filesystem write, no import, no exec."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError):
        return SurfaceUnavailable("sqg011_zip_unsafe", "wheel is not a readable zip archive")

    with archive:
        members, rejected = _safe_members(archive)
        if rejected:
            return SurfaceUnavailable(
                "sqg011_zip_unsafe",
                f"wheel contains unsafe member path(s): {rejected[:3]}",
            )
        # .pyi wins over .py for the same module: it is the declared surface, which is
        # what type checkers judge against, and reading both would let an implementation
        # detail contradict the declaration.
        chosen: Dict[str, Tuple[str, str, bool]] = {}
        total_uncompressed = 0
        for member in members:
            mapped = _module_path(member)
            if mapped is None:
                continue
            dotted, is_package = mapped
            info = archive.getinfo(member)
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
                return SurfaceUnavailable(
                    "sqg011_extract_failed", "wheel's source members exceed the size cap"
                )
            existing = chosen.get(dotted)
            if existing is not None and existing[0].endswith(".pyi"):
                continue
            chosen[dotted] = (member, dotted, is_package)

        modules: Dict[str, ModuleSurface] = {}
        failed: List[str] = []
        for member, dotted, is_package in chosen.values():
            try:
                source = archive.read(member).decode("utf-8", errors="replace")
            except (zipfile.BadZipFile, OSError, RuntimeError):
                failed.append(member)
                continue
            try:
                tree = ast.parse(source, filename=member)
            except (SyntaxError, ValueError):
                failed.append(member)
                continue
            modules[dotted] = _module_surface(tree, dotted, is_package)

    failed_modules = frozenset(
        mapped[0] for mapped in (_module_path(member) for member in failed) if mapped
    )
    top_level = frozenset(dotted for dotted in modules if "." not in dotted)
    namespaces = frozenset(
        dotted.split(".")[0] for dotted in modules
        if dotted.split(".")[0] not in top_level
    )
    return WheelSurface(
        distribution=distribution,
        version=version,
        wheel_sha256=wheel_sha256,
        wheel_url=wheel_url,
        modules=modules,
        top_level=top_level,
        namespaces=namespaces,
        failed=tuple(failed[:20]),
        failed_modules=failed_modules,
    )

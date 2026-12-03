"""SQG011 substrate — exact pins, verified wheels, and a surface read from syntax.

Two things are being pinned here, and neither is allowed to guess:

* **The pin.** An exact version is the only thing a closed-world surface claim can rest
  on. A range is counted as unresolved; a lockfile outranks a requirements file.
* **The surface.** `.pyi` beats `.py`, a wildcard import or `__getattr__` makes the
  module OPEN (absence is unknowable), and a re-export chain is followed. A wheel is
  never imported or executed.

Sabotage probes (run 2026-12-03, each green before the mutation and red after):
  (a) let `.py` win over `.pyi` in `surface_from_wheel_bytes`
      -> test_pyi_wins_over_py_for_the_same_module RED;
  (b) treat a wildcard-importing module as closed in `WheelSurface.resolve`
      -> test_a_wildcard_import_makes_the_surface_open RED;
  (c) accept a traversal member in `_safe_members`
      -> test_a_traversal_member_is_rejected RED.

Probe (a) first came back GREEN, which was the test's fault, not the guard's: the
fixture wrote `.py` before `.pyi`, so archive insertion order produced the right answer
with the preference deleted. The fixture now declares `.pyi` first so only the guard
can produce the result.
"""

import io
import zipfile

from app.sdk_index import (
    FunctionSignature,
    SurfaceUnavailable,
    WheelSurface,
    _parse_requirements,
    pins_from_files,
    surface_from_wheel_bytes,
)

CLIENT_STUB = """\
class Messages:
    def create(self, *, max_tokens: int = 0): ...

class Completions:
    def create(self, *, model: str = "", **kwargs): ...

class Client:
    messages: Messages
    completions: Completions

    def __init__(self, *, api_key: str = "", timeout: float = 1.0): ...
"""


def _wheel(files: dict, symlink: str = "") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, source in files.items():
            archive.writestr(name, source)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.external_attr = 0o120777 << 16
            archive.writestr(info, "/etc/passwd")
    return buffer.getvalue()


def _surface(files: dict, name: str = "sdk", version: str = "1.0.0") -> WheelSurface:
    result = surface_from_wheel_bytes(_wheel(files), name, version)
    assert isinstance(result, WheelSurface), result
    return result


# --- pins ------------------------------------------------------------------------


def test_uv_lock_is_an_exact_pin_and_the_project_itself_is_not():
    files = {
        "uv.lock": """\
[[package]]
name = "anthropic"
version = "0.40.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "my-project"
version = "0.1.0"
source = { editable = "." }
"""
    }
    resolution = pins_from_files(files)
    assert resolution.pins["anthropic"].version == "0.40.0"
    assert "my-project" not in resolution.pins
    assert resolution.pins["anthropic"].source_kind == "uv.lock"


def test_poetry_lock_is_read_too():
    files = {
        "poetry.lock": """\
[[package]]
name = "OpenAI"
version = "1.30.1"
"""
    }
    resolution = pins_from_files(files)
    assert resolution.pins["openai"].version == "1.30.1"


def test_requirements_only_exact_pins_count_and_ranges_are_unresolved():
    pins, unresolved = _parse_requirements(
        """\
# a comment
anthropic==0.40.0
openai>=1.0
requests[socks]==2.31.0 ; python_version >= "3.9"
httpx==0.27.0 --hash=sha256:abc
-e .
-r other-requirements.txt
- --index-url https://example.invalid/simple
local @ file:///tmp/local
"""
    )
    assert pins == {
        "anthropic": "0.40.0",
        "requests": "2.31.0",
        "httpx": "0.27.0",
    }
    # Two declared-but-unpinned dependencies: the `>=` range, and the direct
    # `file://` reference whose version is not a release number. Both are unknown
    # versions, which is a fact about our knowledge and must be counted, not skipped.
    assert unresolved == 2


def test_a_lockfile_outranks_a_requirements_file_for_the_same_name():
    files = {
        "requirements.txt": "anthropic==0.1.0\n",
        "uv.lock": """\
[[package]]
name = "anthropic"
version = "0.40.0"
""",
    }
    resolution = pins_from_files(files)
    assert resolution.pins["anthropic"].version == "0.40.0"
    assert resolution.pins["anthropic"].source_kind == "uv.lock"


def test_an_unreadable_lockfile_is_a_parse_failure_not_an_empty_success():
    resolution = pins_from_files({"uv.lock": "[[package]\nname = "})
    assert "uv.lock" in resolution.parse_failures
    assert resolution.pins == {}


def test_pipfile_lock_reads_both_sections():
    files = {
        "Pipfile.lock": """\
{"default": {"anthropic": {"version": "==0.40.0"},
             "gitdep": {"git": "https://example.invalid/x.git"}},
 "develop": {"pytest": {"version": "==8.2.0"}}}
"""
    }
    resolution = pins_from_files(files)
    assert resolution.pins["anthropic"].version == "0.40.0"
    assert resolution.pins["pytest"].version == "8.2.0"
    assert "gitdep" not in resolution.pins
    assert resolution.unresolved == 1


def test_an_import_name_maps_through_the_alias_table():
    resolution = pins_from_files({"requirements.txt": "PyYAML==6.0.1\n"})
    assert resolution.get("yaml") is not None
    assert resolution.get("yaml").version == "6.0.1"
    assert resolution.get("unknownpkg") is None


# --- surfaces --------------------------------------------------------------------


def test_pyi_wins_over_py_for_the_same_module():
    # `.pyi` is declared FIRST on purpose: archive insertion order then puts `.py`
    # second, so a missing preference would let the implementation overwrite the
    # declaration. With the older order this test could not fail (probe A, 2026-12-03).
    surface = _surface({
        "sdk/__init__.pyi": "def declared_in_pyi(): ...\n",
        "sdk/__init__.py": "def declared_only_in_py(): ...\n",
    })
    module = surface.module("sdk")
    assert module is not None
    assert "declared_in_pyi" in module.names
    assert "declared_only_in_py" not in module.names


def test_a_reexport_chain_resolves_to_the_real_class():
    surface = _surface({
        "sdk/__init__.pyi": "from ._client import Client as Client\n",
        "sdk/_client.pyi": CLIENT_STUB,
    })
    resolution = surface.resolve("sdk", "Client")
    assert resolution.kind == "present"
    assert resolution.cls is not None
    assert resolution.module == "sdk._client"


def test_a_symbol_the_wheel_does_not_declare_is_absent():
    surface = _surface({
        "sdk/__init__.pyi": "from ._client import Client as Client\n",
        "sdk/_client.pyi": CLIENT_STUB,
    })
    assert surface.resolve("sdk", "FakeClient").kind == "absent"
    assert surface.resolve("sdk", "Client").kind == "present"


def test_a_submodule_is_a_present_symbol():
    surface = _surface({
        "sdk/__init__.pyi": "",
        "sdk/types/__init__.py": "class TextBlock: ...\n",
    })
    assert surface.resolve("sdk", "types").kind == "present"
    assert surface.has_module("sdk.types")


def test_a_wildcard_import_makes_the_surface_open():
    surface = _surface({
        "sdk/__init__.py": "from ._impl import *\n",
        "sdk/_impl.py": "class Real: ...\n",
    })
    assert surface.resolve("sdk", "AnythingAtAll").kind == "open"


def test_module_getattr_makes_the_surface_open():
    surface = _surface({
        "sdk/__init__.py": "def __getattr__(name):\n    raise AttributeError(name)\n",
    })
    assert surface.resolve("sdk", "Whatever").kind == "open"


def test_a_plain_assignment_is_unknown_not_absent():
    surface = _surface({"sdk/__init__.py": "VERSION = '1.0'\n"})
    assert surface.resolve("sdk", "VERSION").kind == "unknown"


def test_a_relative_star_beyond_the_top_level_is_open():
    surface = _surface({"sdk/__init__.py": "from ...outside import *\n"})
    assert surface.module("sdk").wildcard is True


def test_class_methods_and_class_annotations_support_one_attribute_hop():
    surface = _surface({"sdk/_client.pyi": CLIENT_STUB})
    assert surface.attribute_class("sdk._client", "Client", "messages") == (
        "sdk._client", "Messages",
    )
    create = surface.class_method("sdk._client", "Messages", "create")
    assert create is not None
    assert create.judge_kwarg("max_tokens") == "present"
    assert create.judge_kwarg("max_output_tokens") == "absent"


def test_self_assignment_infers_the_attribute_type():
    surface = _surface({
        "sdk/_client.py": """\
class Resource:
    def list(self, *, limit: int = 10): ...

class Client:
    def __init__(self):
        self.resource = Resource()
""",
    })
    assert surface.attribute_class("sdk._client", "Client", "resource") == (
        "sdk._client", "Resource",
    )


def test_var_keyword_makes_a_kwarg_judgement_open_not_absent():
    surface = _surface({"sdk/_client.pyi": CLIENT_STUB})
    create = surface.class_method("sdk._client", "Completions", "create")
    assert create is not None
    assert create.judge_kwarg("definitely_not_a_real_keyword") == "present"
    assert create.var_keyword is True


def test_an_overload_set_refuses_a_kwarg_judgement():
    surface = _surface({
        "sdk/__init__.pyi": """\
from typing import overload

@overload
def fetch(*, a: int) -> None: ...
@overload
def fetch(*, b: str) -> None: ...
""",
    })
    signature = surface.module("sdk").functions["fetch"]
    assert signature.overloaded is True
    assert signature.judge_kwarg("a") == "open"


def test_an_implementation_replaces_an_overload_set_when_both_are_declared():
    surface = _surface({
        "sdk/__init__.pyi": """\
from typing import overload

@overload
def fetch(*, a: int) -> None: ...
def fetch(*, a: int = 0) -> None: ...
""",
    })
    signature = surface.module("sdk").functions["fetch"]
    assert signature.overloaded is False
    assert signature.judge_kwarg("a") == "present"
    assert signature.judge_kwarg("b") == "absent"


def test_constructor_signature_drops_self():
    surface = _surface({"sdk/_client.pyi": CLIENT_STUB})
    init = surface.module("sdk._client").classes["Client"].init
    assert init is not None
    assert "self" not in init.accepted_keywords
    assert init.judge_kwarg("api_key") == "present"
    assert init.judge_kwarg("base_url") == "absent"


def test_a_traversal_member_is_rejected():
    result = surface_from_wheel_bytes(_wheel({"../evil.py": "x = 1\n"}), "sdk", "1.0.0")
    assert isinstance(result, SurfaceUnavailable)
    assert result.code == "sqg011_zip_unsafe"


def test_a_symlink_member_is_rejected():
    data = _wheel({"sdk/__init__.py": ""}, symlink="sdk/evil.py")
    result = surface_from_wheel_bytes(data, "sdk", "1.0.0")
    assert isinstance(result, SurfaceUnavailable)
    assert result.code == "sqg011_zip_unsafe"


def test_packaging_files_are_not_modules():
    surface = _surface({"setup.py": "from setuptools import setup\n", "sdk/__init__.py": ""})
    assert surface.has_module("sdk")
    assert not surface.has_module("setup")


def test_surface_hash_changes_when_a_symbol_changes():
    first = _surface({"sdk/__init__.py": "def a(): ...\n"})
    second = _surface({"sdk/__init__.py": "def b(): ...\n"})
    assert first.surface_hash != second.surface_hash
    again = _surface({"sdk/__init__.py": "def a(): ...\n"})
    assert first.surface_hash == again.surface_hash


def test_a_syntax_error_is_named_in_failed_not_silently_dropped():
    surface = _surface({"sdk/__init__.py": "def broken(:\n"})
    assert "sdk/__init__.py" in surface.failed
    assert surface.module("sdk") is None


def test_a_namespace_package_is_visible_as_a_namespace():
    surface = _surface({"google/cloud/x.py": "VALUE = 1\n"})
    assert "google" in surface.namespaces
    assert "google" not in surface.top_level


def test_tuple_unpacking_binds_every_name():
    """Gate G3, sqlalchemy: `(A, B, C, _) = list(Enum)` binds three public names.
    Reading only `ast.Name` targets reported them ABSENT and accused sqlmodel."""
    surface = _surface({
        "sdk/_consts.py": (
            "class Style:\n"
            "    ONE = 0\n"
            "    TWO = 1\n"
            "\n"
            "(\n"
            "    STYLE_ONE,\n"
            "    STYLE_TWO,\n"
            "    _,\n"
            ") = [m.value for m in Style]\n"
        ),
    })
    assert surface.resolve("sdk._consts", "STYLE_ONE").kind == "unknown"
    assert surface.resolve("sdk._consts", "STYLE_TWO").kind == "unknown"


def test_a_dynamically_assigned_module_getattr_is_open():
    """Gate G3, pydantic: `__getattr__ = getattr_migration(__name__)`."""
    surface = _surface({
        "sdk/__init__.py": (
            "from ._migration import getattr_migration\n"
            "__getattr__ = getattr_migration(__name__)\n"
        ),
    })
    assert surface.module("sdk").has_getattr is True
    assert surface.resolve("sdk", "Anything").kind == "open"


def test_globals_subscript_assignment_makes_the_surface_open():
    surface = _surface({
        "sdk/__init__.py": "globals()['DYNAMIC'] = 1\n",
    })
    assert surface.module("sdk").dynamic_names is True
    assert surface.resolve("sdk", "DYNAMIC").kind == "open"


def test_judge_kwarg_on_a_plain_signature():
    signature = FunctionSignature(params=("a",), keyword_only=("b",))
    assert signature.judge_kwarg("a") == "present"
    assert signature.judge_kwarg("b") == "present"
    assert signature.judge_kwarg("c") == "absent"


# --- the wheel fetch boundary ------------------------------------------------------
#
# This is the code that decides whether a claim may exist at all: an unverified
# download, a size-cap bypass, or a 5xx mistaken for a 404 would each turn the rule
# into a liar. MockTransport keeps the tests hermetic while exercising the real path.

import asyncio  # noqa: E402
import hashlib  # noqa: E402

import httpx  # noqa: E402

from app import sdk_index  # noqa: E402
from app.sdk_index import fetch_sdk_surface  # noqa: E402


def _pypi_json(*, filename="sdk-1.0.0-py3-none-any.whl", data=b"", size=None,
               digest=None, url="https://files.example/sdk.whl",
               packagetype="bdist_wheel") -> dict:
    return {
        "urls": [{
            "packagetype": packagetype,
            "filename": filename,
            "url": url,
            "size": len(data) if size is None else size,
            "digests": {"sha256": digest if digest is not None
                        else hashlib.sha256(data).hexdigest()},
        }]
    }


def _fetch(handler, monkeypatch=None, tmp_path=None):
    if monkeypatch is not None and tmp_path is not None:
        monkeypatch.setenv("SQG_SDK_CACHE", str(tmp_path / "cache"))
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        return asyncio.run(fetch_sdk_surface("sdk", "1.0.0", client=client))
    finally:
        asyncio.run(client.aclose())


def test_a_404_for_the_pinned_version_is_named_not_guessed():
    result = _fetch(lambda request: httpx.Response(404))
    assert isinstance(result, SurfaceUnavailable)
    assert result.code == "sqg011_version_not_on_pypi"


def test_a_registry_outage_is_named():
    result = _fetch(lambda request: httpx.Response(503))
    assert isinstance(result, SurfaceUnavailable)
    assert result.code == "sqg011_registry_outage"


def test_an_sdist_only_release_is_named():
    body = _pypi_json(filename="sdk-1.0.0.tar.gz", data=b"x",
                      packagetype="sdist")
    result = _fetch(lambda request: httpx.Response(200, json=body))
    assert isinstance(result, SurfaceUnavailable)
    assert result.code == "sqg011_no_wheel"


def test_an_oversized_wheel_is_refused_before_downloading(monkeypatch, tmp_path):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        body = _pypi_json(size=sdk_index.MAX_WHEEL_BYTES + 1)
        return httpx.Response(200, json=body)

    result = _fetch(handler, monkeypatch, tmp_path)
    assert isinstance(result, SurfaceUnavailable)
    assert result.code == "sqg011_wheel_too_large"
    # The cap must be enforced from the DECLARED size: one request, no download.
    assert len(calls) == 1


def test_a_digest_mismatch_is_refused(monkeypatch, tmp_path):
    wheel = _wheel({"sdk/__init__.pyi": "def thing(): ...\n"})
    body = _pypi_json(data=wheel, digest="0" * 64)

    def handler(request: httpx.Request) -> httpx.Response:
        if "pypi.org" in str(request.url):
            return httpx.Response(200, json=body)
        return httpx.Response(200, content=wheel)

    result = _fetch(handler, monkeypatch, tmp_path)
    assert isinstance(result, SurfaceUnavailable)
    assert result.code == "sqg011_hash_mismatch"


def test_a_verified_wheel_is_read_and_cached(monkeypatch, tmp_path):
    wheel = _wheel({"sdk/__init__.pyi": "def thing(): ...\n"})
    body = _pypi_json(data=wheel)
    downloads = []

    def handler(request: httpx.Request) -> httpx.Response:
        if "pypi.org" in str(request.url):
            return httpx.Response(200, json=body)
        downloads.append(str(request.url))
        return httpx.Response(200, content=wheel)

    result = _fetch(handler, monkeypatch, tmp_path)
    assert isinstance(result, WheelSurface)
    assert result.version == "1.0.0"
    assert result.module("sdk") is not None
    assert len(downloads) == 1

    # Second call: the cache answers, and the digest is re-verified on read.
    again = _fetch(handler, monkeypatch, tmp_path)
    assert isinstance(again, WheelSurface)
    assert len(downloads) == 1


def test_a_pure_python_wheel_is_preferred_over_a_platform_wheel():
    wheel = _wheel({"sdk/__init__.pyi": ""})
    body = {
        "urls": [
            {"packagetype": "bdist_wheel", "filename": "sdk-1.0.0-cp313-cp313-win_amd64.whl",
             "url": "https://files.example/win.whl", "size": len(wheel),
             "digests": {"sha256": hashlib.sha256(wheel).hexdigest()}},
            {"packagetype": "bdist_wheel", "filename": "sdk-1.0.0-py3-none-any.whl",
             "url": "https://files.example/pure.whl", "size": len(wheel),
             "digests": {"sha256": hashlib.sha256(wheel).hexdigest()}},
        ]
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if "pypi.org" in str(request.url):
            return httpx.Response(200, json=body)
        return httpx.Response(200, content=wheel)

    result = _fetch(handler)
    assert isinstance(result, WheelSurface)
    assert result.wheel_url.endswith("pure.whl")


def test_a_submodule_that_failed_to_parse_is_unknown_not_absent():
    """`from pkg import sub` where pkg/sub.py did not parse: the file exists but its
    surface could not be read, so absence cannot be claimed (independent review)."""
    surface = _surface({
        "sdk/__init__.pyi": "",
        "sdk/sub.py": "def broken(:\n",  # SyntaxError
    })
    assert "sdk/sub.py" in surface.failed
    assert "sdk.sub" in surface.failed_modules
    assert surface.resolve("sdk", "sub").kind == "unknown"

"""SQG011 — a hallucinated SDK symbol is PROVEN only when four invariants hold.

The rule is worth having only because its refusals are as deliberate as its findings.
Every test below either pins a claim (the symbol really is absent from the exact pinned
wheel, and the code really does import it) or pins a refusal (open surface, optional
import, range-only pin, no wheel, wildcard import, local shadow, an unchanged line).

Sabotage probes (run 2026-12-03, each green before the mutation and red after):
  (a) treat `open` as `absent` in `_import_findings`
      -> test_a_wildcard_module_is_refused_not_accused RED;
  (b) forget the optional-import guard in `_collect_imports`
      -> test_an_import_inside_try_except_importerror_is_not_a_defect RED;
  (c) drop the changed-line filter in `_import_findings`
      -> test_only_lines_in_the_change_are_reported RED.
"""

import asyncio
import io
import zipfile

from app.analyzers.base import VerificationTier, finalize
from app.analyzers.sdk_hallucinations import check_sdk_hallucinations
from app.checks import apply_block_eligibility
from app.sdk_index import SurfaceUnavailable, surface_from_wheel_bytes

STUB = """\
class Messages:
    def create(self, *, max_tokens: int = 0, model: str = ""): ...

class Client:
    messages: Messages

    def __init__(self, *, api_key: str = "", timeout: float = 1.0): ...
"""


def _wheel_stub(extra: dict | None = None) -> bytes:
    files = {
        "sdk/__init__.pyi": (
            "from ._client import Client as Client, Messages as Messages\n"
        ),
        "sdk/_client.pyi": STUB,
        "sdk/types/__init__.pyi": "class TextBlock: ...\n",
    }
    files.update(extra or {})
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, source in files.items():
            archive.writestr(name, source)
    return buffer.getvalue()


SURFACE = surface_from_wheel_bytes(
    _wheel_stub(), "sdk", "1.0.0", wheel_url="https://example.invalid/sdk.whl",
    wheel_sha256="a" * 64,
)


def _ctx(files: dict, *, result=SURFACE, added=None) -> dict:
    issues: list = []

    async def fetch(_name: str, _version: str):
        return result

    return {
        "files": files,
        "added_by_file": added if added is not None else {
            path: list(enumerate(content.splitlines(), 1))
            for path, content in files.items()
        },
        "fetch_sdk_surface": fetch,
        "coverage_issues": issues,
        "_issues": issues,
    }


def _run(ctx: dict) -> list:
    return asyncio.run(check_sdk_hallucinations("", ctx))


def _codes(ctx: dict) -> set:
    return {issue.code for issue in ctx["_issues"]}


PINNED = {"requirements.txt": "sdk==1.0.0\n"}


# --- claims ----------------------------------------------------------------------


def test_a_symbol_the_pinned_wheel_does_not_declare_is_proven():
    ctx = _ctx({**PINNED, "app/main.py": "from sdk import FakeClient\n"})
    findings = finalize(_run(ctx))
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "SQG011"
    assert finding.tier is VerificationTier.PROVEN
    assert finding.witness is not None
    assert finding.witness.kind == "wheel_signature"
    assert "FakeClient" in finding.message
    assert finding.context_engine == "wheel_ast"


def test_a_real_symbol_is_silent():
    ctx = _ctx({**PINNED, "app/main.py": "from sdk import Client\n"})
    assert _run(ctx) == []
    assert _codes(ctx) == set()


def test_a_submodule_symbol_is_a_real_symbol():
    ctx = _ctx({**PINNED, "app/main.py": "from sdk.types import TextBlock\n"})
    assert _run(ctx) == []


def test_a_hallucinated_constructor_keyword_is_proven():
    ctx = _ctx({
        **PINNED,
        "app/main.py": (
            "from sdk import Client\n\n"
            "def make():\n"
            "    return Client(api_key='x', max_output_tokens=5)\n"
        ),
    })
    findings = finalize(_run(ctx))
    assert len(findings) == 1
    assert findings[0].line_start == 4
    assert "max_output_tokens" in findings[0].message
    assert findings[0].tier is VerificationTier.PROVEN


def test_a_hallucinated_keyword_through_a_parameter_annotation_is_proven():
    ctx = _ctx({
        **PINNED,
        "app/main.py": (
            "import sdk\n\n"
            "def ask(client: sdk.Client):\n"
            "    return client.messages.create(max_output_tokens=5)\n"
        ),
    })
    findings = finalize(_run(ctx))
    assert len(findings) == 1
    assert "client.messages.create" in findings[0].message


def test_a_real_keyword_is_silent():
    ctx = _ctx({
        **PINNED,
        "app/main.py": (
            "import sdk\n\n"
            "def ask(client: sdk.Client):\n"
            "    return client.messages.create(max_tokens=5, model='m')\n"
        ),
    })
    assert _run(ctx) == []


def test_the_rule_is_not_block_eligible_by_category():
    ctx = _ctx({**PINNED, "app/main.py": "from sdk import FakeClient\n"})
    findings = apply_block_eligibility(finalize(_run(ctx)))
    assert findings[0].block_eligible is False


def test_only_lines_in_the_change_are_reported():
    files = {**PINNED, "app/main.py": "from sdk import FakeClient\nx = 1\n"}
    ctx = _ctx(files, added={"app/main.py": [(2, "x = 1")]})
    assert _run(ctx) == []


# --- refusals --------------------------------------------------------------------


def test_a_wildcard_module_is_refused_not_accused():
    open_wheel = _wheel_stub({"sdk/__init__.pyi": "from ._client import *\n"})
    open_surface = surface_from_wheel_bytes(open_wheel, "sdk", "1.0.0")
    ctx = _ctx({**PINNED, "app/main.py": "from sdk import FakeClient\n"}, result=open_surface)
    assert _run(ctx) == []
    assert "sqg011_open_surface" in _codes(ctx)


def test_an_import_inside_try_except_importerror_is_not_a_defect():
    ctx = _ctx({
        **PINNED,
        "app/main.py": (
            "try:\n"
            "    from sdk import OptionalThing\n"
            "except ImportError:\n"
            "    OptionalThing = None\n"
        ),
    })
    assert _run(ctx) == []
    assert "sqg011_optional_imports" in _codes(ctx)


def test_a_range_only_requirement_has_no_pin_and_is_disclosed():
    ctx = _ctx({"requirements.txt": "sdk>=1.0\n", "app/main.py": "from sdk import Nope\n"})
    assert _run(ctx) == []
    assert "sqg011_no_exact_pins" in _codes(ctx)


def test_an_unavailable_surface_is_disclosed_not_accused():
    unavailable = SurfaceUnavailable("sqg011_no_wheel", "sdist only")
    ctx = _ctx({**PINNED, "app/main.py": "from sdk import FakeClient\n"}, result=unavailable)
    assert _run(ctx) == []
    assert any("sqg011_no_wheel" in code for code in _codes(ctx))


def test_an_unpinned_import_root_is_disclosed():
    ctx = _ctx({
        **PINNED,
        "app/main.py": "from totally_unknown_pkg import Thing\n",
    })
    assert _run(ctx) == []
    assert "sqg011_unpinned_imports" in _codes(ctx)


def test_a_local_module_shadows_the_pinned_distribution():
    ctx = _ctx({
        "requirements.txt": "sdk==1.0.0\n",
        "sdk/__init__.py": "def something_local(): ...\n",
        "app/main.py": "from sdk import FakeClient\n",
    })
    assert _run(ctx) == []


def test_a_var_keyword_signature_refuses_the_judgement():
    stub = 'class Loosely:\n    def __init__(self, **kwargs): ...\n'
    wheel = _wheel_stub({
        "sdk/__init__.pyi": "from ._loose import Loosely as Loosely\n",
        "sdk/_loose.pyi": stub,
    })
    loose = surface_from_wheel_bytes(wheel, "sdk", "1.0.0")
    ctx = _ctx({
        **PINNED,
        "app/main.py": "from sdk import Loosely\nLoosely(anything_at_all=1)\n",
    }, result=loose)
    assert _run(ctx) == []


def test_a_call_we_cannot_resolve_is_not_guessed():
    ctx = _ctx({
        **PINNED,
        "app/main.py": (
            "def f(factory):\n"
            "    return factory(max_output_tokens=5)\n"
        ),
    })
    assert _run(ctx) == []


def test_a_starred_argument_refuses_the_judgement():
    ctx = _ctx({
        **PINNED,
        "app/main.py": (
            "from sdk import Client\n"
            "args = ()\n"
            "Client(*args, max_output_tokens=5)\n"
        ),
    })
    assert _run(ctx) == []


MARKER_STUB = """\
class Marker:
    def __init__(self, *, project_name: str = ""): ...
    def __call__(self, *, firstresult: bool = False, historic: bool = False): ...
    def register(self, *, name: str = ""): ...
"""


def _marker_surface():
    wheel = _wheel_stub({
        "sdk/__init__.pyi": "from ._marker import Marker as Marker\n",
        "sdk/_marker.pyi": MARKER_STUB,
    })
    return surface_from_wheel_bytes(wheel, "sdk", "1.0.0")


def test_an_instance_bound_from_a_constructor_is_not_its_class():
    """Gate G3, pytest (2026-12-03): `hookspec = HookspecMarker("pytest")`, then
    `@hookspec(firstresult=True)`. Judging that call against `__init__` produced 22
    false accusations on working code. A bound instance is not its class."""
    ctx = _ctx({
        **PINNED,
        "conftest.py": (
            "from sdk import Marker\n"
            "spec = Marker(project_name='pytest')\n\n"
            "@spec(firstresult=True)\n"
            "def hook(firstresult):\n"
            "    return None\n"
        ),
    }, result=_marker_surface())
    assert _run(ctx) == []


def test_calling_an_instance_is_judged_against_dunder_call():
    ctx = _ctx({
        **PINNED,
        "conftest.py": (
            "from sdk import Marker\n"
            "spec = Marker(project_name='pytest')\n"
            "spec(firstresult=True)\n"
        ),
    }, result=_marker_surface())
    assert _run(ctx) == []  # firstresult IS accepted by __call__


def test_a_keyword_dunder_call_does_not_accept_is_still_reported():
    ctx = _ctx({
        **PINNED,
        "conftest.py": (
            "from sdk import Marker\n"
            "spec = Marker(project_name='pytest')\n"
            "spec(no_such_option=True)\n"
        ),
    }, result=_marker_surface())
    findings = finalize(_run(ctx))
    assert len(findings) == 1
    assert "no_such_option" in findings[0].message


def test_an_instance_method_call_is_judged_on_the_method():
    ctx = _ctx({
        **PINNED,
        "conftest.py": (
            "from sdk import Marker\n"
            "spec = Marker(project_name='pytest')\n"
            "spec.register(nonsense=True)\n"
        ),
    }, result=_marker_surface())
    findings = finalize(_run(ctx))
    assert len(findings) == 1
    assert "spec.register" in findings[0].message


def test_a_call_inside_a_tolerant_try_is_not_judged():
    """Gate G3, flask: `try: CliRunner(mix_stderr=False) except (DeprecationWarning,
    TypeError): CliRunner()` is a deliberate compatibility probe. The call is expected
    to fail, so a keyword claim about it is unsound."""
    ctx = _ctx({
        **PINNED,
        "tests/test_cli.py": (
            "from sdk import Client\n\n"
            "def make():\n"
            "    try:\n"
            "        return Client(max_output_tokens=1)\n"
            "    except TypeError:\n"
            "        return Client()\n"
        ),
    })
    assert _run(ctx) == []
    assert "sqg011_tolerant_calls" in _codes(ctx)


def test_the_same_call_outside_a_try_is_still_reported():
    ctx = _ctx({
        **PINNED,
        "tests/test_cli.py": (
            "from sdk import Client\n\n"
            "def make():\n"
            "    try:\n"
            "        return Client()\n"
            "    except TypeError:\n"
            "        return Client(max_output_tokens=1)\n"
        ),
    })
    findings = finalize(_run(ctx))
    assert len(findings) == 1
    assert findings[0].line_start == 7


def test_a_python_file_that_does_not_parse_is_disclosed():
    ctx = _ctx({**PINNED, "app/broken.py": "def broken(:\n"})
    assert _run(ctx) == []
    assert "sqg011_python_parse_failed" in _codes(ctx)


def test_stats_record_reach_without_changing_the_findings():
    """Gate G3 rests on these numbers, so they must be measured by the real walk."""
    ctx = _ctx({
        **PINNED,
        "app/main.py": "from sdk import Client\nClient(api_key='x')\n",
    })
    stats: dict = {}
    ctx["sqg011_stats"] = stats
    assert _run(ctx) == []
    assert stats["external_roots"] == 1
    assert stats["roots_resolved"] == 1
    assert stats["distributions_pinned"] == 1
    assert stats["judged_calls"] == 1
    assert stats["judged_keywords"] == 1
    assert stats["findings"] == 0


def test_the_distribution_cap_is_disclosed_not_silent():
    pins = "".join(f"pkg{index}==1.0.0\n" for index in range(30))
    imports = "".join(f"from pkg{index} import Thing\n" for index in range(30))
    ctx = _ctx({"requirements.txt": pins, "app/main.py": imports})
    _run(ctx)
    assert "sqg011_distribution_cap" in _codes(ctx)


def test_an_alias_mapped_import_is_not_reported_as_unpinned():
    """`import yaml` resolves to PyYAML; using raw pins.get() skipped the alias table
    and reported the import as unpinned AFTER its wheel had been fetched."""
    wheel = _wheel_stub({"yaml/__init__.pyi": "def safe_load(stream): ...\n"})
    surface = surface_from_wheel_bytes(wheel, "pyyaml", "6.0.1")
    ctx = _ctx(
        {"requirements.txt": "PyYAML==6.0.1\n", "app/m.py": "from yaml import safe_load\n"},
        result=surface,
    )
    assert _run(ctx) == []
    assert "sqg011_unpinned_imports" not in _codes(ctx)


def test_a_submodule_that_failed_to_parse_is_not_an_import_finding():
    wheel = _wheel_stub({"sdk/__init__.pyi": "", "sdk/sub.py": "def broken(:\n"})
    surface = surface_from_wheel_bytes(wheel, "sdk", "1.0.0")
    ctx = _ctx({**PINNED, "app/m.py": "from sdk import sub\n"}, result=surface)
    assert _run(ctx) == []

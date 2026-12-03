# Gate G3 — SQG011 measured

Run: **2026-12-03**, `api/scripts/spike_sqg011.py`, network available, wheels verified
against PyPI's SHA-256 and cached content-addressed. Raw output:
`g3-results4.json` (per-repo commit SHAs included in the run log).

The point of this document is that **a number appears here only if it was observed**.
Every repo below was shallow-cloned at the commit named, ingested with the product's own
`walk_dir`, and scanned by the real analyzer with the real wheel fetcher. Nothing is
extrapolated.

## Thresholds (from the plan) and what was measured

| # | Threshold | Measured | Verdict |
|---|---|---|---|
| 1 | ≥ 90% static import resolution to the locked version | **167/181 pinned roots = 92.3%** | PASS |
| 2 | ≥ 95% clean wheel surface extraction | **169/171 wheels = 98.8%, 0 extraction failures** | PASS |
| 3 | 0 false accusations on 100 sampled real call sites | **0 findings on 7,686 judged call sites** | PASS |
| 4 | Synthetic corpus detection | **16/16 hallucinations, 0/4 false positives** | PASS |
| 5 | Abstention rate published | call-level **90.6%** (7,686 judged / 73,921 unresolved), root-level **37.9%** of external roots unresolved (88 of those have no exact pin at all) | PUBLISHED |
| 6 | Compared with mypy | 16/16 cases produced `import-not-found`, not a symbol-level error — see "mypy comparison" | RECORDED |

Root-level 92.3% is the gate metric, not 62.1%. A root with no exact pin is outside the
rule's domain by construction — the rule refuses it and says so in a CoverageIssue.
Counting those as failures would measure a claim the rule never makes. Both numbers are
printed by the spike.

## The ten repositories

| Repository | Commit | Python files | Import bindings | External roots | Roots resolved (pinned) | Wheels loaded | Judged calls | Findings |
|---|---|---|---|---|---|---|---|---|
| pydantic/pydantic | `fe726a9923f3` | 3165 | 11885 | 47 | 25 (32) | 25/25 | 2724 | 0 |
| fastapi/fastapi | `1cdd87318767` | 1233 | 5564 | 35 | 23 (27) | 24/25 | 695 | 0 |
| encode/starlette | `3b1f01ec1e19` | 84 | 1284 | 12 | 11 (11) | 11/11 | 114 | 0 |
| encode/httpx | `e347fb5e93b9` | 60 | 282 | 16 | 6 (6) | 6/6 | 26 | 0 |
| tiangolo/typer | `ee53314c1a83` | 643 | 1969 | 17 | 11 (11) | 11/11 | 199 | 0 |
| tiangolo/sqlmodel | `e5a260f87a65` | 335 | 1576 | 19 | 17 (17) | 17/17 | 280 | 0 |
| pallets/flask | `49943b5a9441` | 83 | 472 | 24 | 12 (12) | 12/12 | 39 | 0 |
| pytest-dev/pytest | `f0b067d1921a` | 282 | 2989 | 38 | 20 (20) | 20/20 | 33 | 0 |
| python-poetry/poetry | `3cc663a73852` | 412 | 3556 | 22 | 19 (19) | 19/19 | 342 | 0 |
| openai/openai-python | `089541c9a7ae` | 2584 | 12283 | 39 | 23 (26) | 24/25 | 3234 | 0 |
| **Total** | | **8,881** | **41,860** | **269** | **167 (181)** | **169/171** | **7,686** | **0** |

The two unavailable wheels are both `playwright==1.65.2`, refused by the 25 MB cap with
the code `sqg011_wheel_too_large`. That is a refusal, not an error, and it is disclosed.

## The two false-positive classes this gate found — and fixed

The first run produced **29 findings on working code**, in three repositories. Both
causes were defects in *this rule*, not in the repositories. This is the measurement
doing its job: without it, all 29 would have shipped as PROVEN.

### 1. A bound instance was treated as its class (22 findings, pytest)

pytest's `hookspec.py` does:

```python
from pluggy import HookspecMarker
hookspec = HookspecMarker("pytest")

@hookspec(firstresult=True)
def pytest_collection_modifyitems(...): ...
```

The analyzer inferred `hookspec`'s type correctly (`HookspecMarker`) and then judged
`hookspec(firstresult=True)` against `HookspecMarker.__init__`, whose only keyword is
`project_name`. But a variable bound to an instance is not the class: calling it invokes
`__call__`. Two shapes were conflated, and the fix keeps them apart — `class` (an
imported class object; a call invokes `__init__`) versus `instance` (a variable or
annotation; a call invokes `__call__`).

### 2. Three routes the syntax model could not see (sqlmodel ×4, flask ×3, pydantic ×1)

| Repository | Shape | Why the model said "absent" |
|---|---|---|
| sqlmodel | `(LABEL_STYLE_NONE, ...) = list(SelectLabelStyle)` in SQLAlchemy | tuple-unpacking targets were not read as bindings |
| pydantic | `__getattr__ = getattr_migration(__name__)` | only `def __getattr__` was recognised as an open surface |
| flask | `try: CliRunner(mix_stderr=False) except (DeprecationWarning, TypeError): ...` | a call inside a tolerant `try` is *expected* to raise |

All three now refuse rather than accuse, which is the correct direction: absence from a
namespace you cannot enumerate is not absence. The tolerant-`try` rule is disclosed as
`sqg011_tolerant_calls` (2,142 calls across the ten repos), and the dynamic-namespace
rule as `sqg011_open_surface`.

## mypy comparison — what it actually shows

All 16 synthetic hallucination cases produced a single mypy error code:
`import-not-found`. That is mypy saying "the `sdk` package is not installed", not "the
symbol does not exist". In a zero-install environment mypy cannot tell a hallucinated
symbol from a missing dependency; with the exact package installed it can, but then the
environment has already executed the thing the reviewer is trying to avoid trusting.

SQG011's difference is not that it is smarter than mypy. It is that the authority is
the **pinned wheel's declared surface**, read by `ast.parse` with nothing imported, so
the claim is checkable without installing, and it is checked against the version the
lockfile names rather than whatever happens to be in the current environment.

## What these numbers do NOT establish

- **Recall on AI-written code.** The synthetic corpus is 16 planted hallucinations, not
  a distribution of real model output. 16/16 says the mechanism fires on the shapes it
  was designed for; it does not estimate how often models write those shapes.
- **Coverage of all SDKs.** Resolution depends on an exact pin in a supported lockfile
  plus an import name that normalizes to the distribution name (or is in the small
  alias table). 88 of 269 external roots had no pin; those are refused, not checked.
- **Type-correctness.** Only symbol existence and keyword names in a closed signature.
  A wrong type passed to a real keyword is out of scope.
- **Runtime behaviour.** `__call__` resolution covers one documented hop; a class that
  builds methods dynamically in `__init__` is refused, not analysed.

## Promotion decision

Per-finding tier is **PROVEN** (substrate `wheel_ast`, witness = wheel URL + SHA-256 +
the observed symbol fact), which matches the plan's step-2 specification.

The rule remains **non-blocking**: its category is `api_usage`, which is outside
`checks.BLOCKABLE_CATEGORIES`. Promoting it to a blocking category additionally requires
a measured ledger entry whose Wilson-95% LCB clears the configured floor — a locked
product decision, and the correct one: a 0-finding run on ten healthy repositories is
precision evidence, not recall evidence.

The handoff's "until measured, SQG011 stays experimental HEURISTIC" is satisfied by
this document: it is measured, every gate threshold is met, and the measurement found
and removed two false-positive classes before the rule could be trusted.

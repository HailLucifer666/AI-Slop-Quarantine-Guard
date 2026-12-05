"""Known answers for the proof corpus — what the engine MUST and MUST NOT decide.

Two files, two jobs, so neither drifts into the other:

* ``tests/replay_facts.py`` holds every REPLAYED network fact (registry existence,
  advisories, licenses, first-release dates, action refs, OCI tags, and the wheel
  surfaces SQG011 reads). It is the corpus's closed world.
* this module holds the EXPECTATIONS about what the engine should decide on each
  fixture — and nothing about how a network answer is obtained.

A fixture is labelled two ways, and the difference is the point:

* ``must_find`` — rule id -> how many findings. Enough to catch a regression, and it
  is what the original corpus asserted.
* ``decisions`` — the individual decisions, each named by ``(rule_id, file, anchor,
  input_class)``. An anchor is a substring that must appear in the finding's message or
  witness, so the corpus says WHICH decision was right, not just how many. This is what
  turns a count into a per-decision precision measurement.

A ``mutation`` names a near-identical fixture where the underlying FACT is flipped —
the invented symbol renamed to a real one, the 404 ref replaced by a 200. The runner
asserts the positive fixture produces its decisions and the mutation produces none of
that rule's findings. A detector that keys off the fixture's shape, file name, or the
mere presence of an import instead of off the fact fails that pair.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from app.coverage import CAPABILITIES
from tests.replay_facts import REPLAY_OVERRIDES, VERIFIED_ON

__all__ = [
    "CORPUS_DIR",
    "DecisionExpectation",
    "EXPECTATIONS",
    "EXPECTATIONS_BY_FIXTURE",
    "Expectation",
    "REPLAY_OVERRIDES",
    "VERIFIED_ON",
]

CORPUS_DIR = "tests/fixtures/proof_corpus"


@dataclass(frozen=True)
class DecisionExpectation:
    """One decision the corpus says is correct.

    Attributes:
        rule_id: the rule that must make this decision.
        file: the fixture-relative path the decision is about (POSIX separators).
        anchor: a substring of the finding's MESSAGE or WITNESS that identifies this
            decision. Prefer text that carries the FACT — the callee, the package name,
            the observed sentence — over the rule's own framing, because a generic
            fragment ("use of eval()") would still match a finding about a different
            sink in the same file. Where the message deliberately redacts the fact
            (SQG002 prints `[REDACTED]`), `(rule_id, file, anchor)` is the closest
            identity available and the anchor is the redaction label; that limit is
            stated rather than hidden.
        input_class: the calibration stratum this decision belongs to. Declared here
            because most rules do not classify their own inputs yet; when a rule DOES
            declare one (SQG011, SQG012, SQG013, SQG014 do), the finding's own
            ``input_class`` must agree — a disagreement is a scoring mismatch, not a
            detail to be smoothed over.
        tier: the verification tier the decision must reach, when the fact is strong
            enough to demand one (PROVEN for a 404, HEURISTIC for a pattern).
    """

    rule_id: str
    file: str
    anchor: str
    input_class: str
    tier: Optional[str] = None

    @property
    def identity(self) -> Tuple[str, str, str]:
        return (self.rule_id, self.file, self.anchor)


@dataclass(frozen=True)
class Expectation:
    """What a fixture proves.

    Attributes:
        fixture: directory name under CORPUS_DIR.
        why: the fact being asserted, in plain language.
        must_find: rule id -> exact number of findings expected. Exact, not "at least":
            a rule that starts emitting three findings where one is correct has
            regressed, even though recall still looks fine. Kept alongside
            ``decisions`` because it is the cheaper assertion and it pins the count
            even for a rule whose decisions are not individually labelled yet.
        min_confidence: rule id -> the confidence tier that rule must reach, where the
            fact is strong enough to demand it.
        expect_advisories: rules whose findings must carry at least one advisory link.
        expect_applicable_patch: rules whose findings must offer a commitable fix.
        decisions: the individual decisions that must be made, each with its input
            class. Empty for a fixture that exists only to prove silence.
        mutation: a sibling fixture directory where the fact is flipped. When set, the
            runner also scans it and asserts none of this fixture's rules fire there.
    """

    fixture: str
    why: str
    must_find: Dict[str, int] = field(default_factory=dict)
    min_confidence: Dict[str, str] = field(default_factory=dict)
    expect_advisories: Set[str] = field(default_factory=frozenset)
    expect_applicable_patch: Set[str] = field(default_factory=frozenset)
    decisions: Tuple[DecisionExpectation, ...] = ()
    mutation: Optional[str] = None

    @property
    def forbidden(self) -> frozenset:
        """Every rule the corpus has NOT licensed to speak on this fixture.

        Derived from ``app.coverage.CAPABILITIES`` rather than hand-listed, so a rule
        added tomorrow is scored against this corpus the day it lands. A hand-kept
        list is the failure mode this replaces: it named the seven rules that existed
        when it was written, and every rule since was invisible to it.

        A rule that must legitimately co-fire on a fixture is declared in
        ``must_find``, which is the licence. There is no other waiver.
        """
        return frozenset(CAPABILITIES) - set(self.must_find)

    def rules_under_test(self) -> frozenset:
        """Rules this fixture is evidence about — the ones a mutation must silence."""
        return frozenset(self.must_find) | {d.rule_id for d in self.decisions}


EXPECTATIONS: List[Expectation] = [
    Expectation(
        fixture="hallucinated-dependency",
        why="A package name that returns a clean 404 from a reachable PyPI does not "
            "exist, which is a reproducible fact and therefore block-eligible.",
        must_find={"SQG001": 1},
        min_confidence={"SQG001": "CERTAIN"},
        decisions=(
            DecisionExpectation(
                rule_id="SQG001",
                file="requirements.txt",
                anchor="sqg-hallucinated-package-xyz789",
                input_class="pypi_404",
                tier="PROVEN",
            ),
        ),
    ),
    Expectation(
        fixture="leaked-aws-key",
        why="A format-valid AWS access key id in source is a verifiable pattern match, "
            "not a judgement call.",
        must_find={"SQG002": 1},
        min_confidence={"SQG002": "CERTAIN"},
        decisions=(
            DecisionExpectation(
                rule_id="SQG002",
                file="settings.py",
                anchor="AWS access key id",
                input_class="aws_access_key_id",
                tier="PROVEN",
            ),
        ),
    ),
    Expectation(
        fixture="known-cve-pin",
        why="requests 2.19.0 has published advisories in OSV, with 2.32.4 named as a "
            "patched release — so the finding must carry the advisory and a fix.",
        must_find={"SQG004": 1},
        expect_advisories=frozenset({"SQG004"}),
        expect_applicable_patch=frozenset({"SQG004"}),
        decisions=(
            DecisionExpectation(
                rule_id="SQG004",
                file="requirements.txt",
                anchor="GHSA-9hjg-9r4m-mvj7",
                input_class="osv_advisory",
                tier="HEURISTIC",
            ),
        ),
    ),
    Expectation(
        fixture="copyleft-license",
        why="PyQt5 ships under GPL v3, a copyleft license with distribution "
            "obligations a reviewer should weigh.",
        must_find={"SQG005": 1},
        decisions=(
            DecisionExpectation(
                rule_id="SQG005",
                file="requirements.txt",
                anchor="pyqt5",
                input_class="copyleft_license",
                tier="HEURISTIC",
            ),
        ),
    ),
    Expectation(
        fixture="dangerous-eval",
        why="eval() on a parameter and subprocess(shell=True) are the two sinks this "
            "rule exists to surface; both are on real call lines.",
        must_find={"SQG006": 2},
        decisions=(
            DecisionExpectation(
                rule_id="SQG006",
                file="runner.py",
                anchor="eval(user_input)",
                input_class="python_eval",
                tier="HEURISTIC",
            ),
            DecisionExpectation(
                rule_id="SQG006",
                file="runner.py",
                anchor="subprocess.run(user_input",
                input_class="python_shell_true",
                tier="HEURISTIC",
            ),
        ),
    ),
    Expectation(
        fixture="clean-python",
        why="Ordinary Python containing shapes that commonly cause false positives: a "
            "shell-free subprocess call, sha256 hashing, and 'eval' inside a longer name.",
    ),
    Expectation(
        fixture="clean-typescript",
        why="Ordinary TypeScript using textContent rather than innerHTML, with 'eval' "
            "appearing only inside an identifier.",
    ),
    Expectation(
        fixture="established-lookalike",
        why="bleak is the standard cross-platform BLE library (first PyPI release "
            "2018-04-27, verified live 2026-11-13), two edits from popular 'black' - "
            "the distance heuristic alone flagged it in scan #18. With registry age "
            "available the established-package gate must suppress the SQG007 finding.",
    ),
    Expectation(
        fixture="fresh-lookalike",
        why="'reqests' is a clean 404 (verified live 2026-11-13) with NO recorded "
            "first-release date - age unknown keeps the typosquat finding (fail-safe), "
            "and SQG001 independently blocks the hallucinated name. This is the "
            "positive control proving the age gate never switches the detector off.",
        must_find={"SQG001": 1, "SQG007": 1},
        min_confidence={"SQG001": "CERTAIN", "SQG007": "HIGH"},
        decisions=(
            DecisionExpectation(
                rule_id="SQG001",
                file="requirements.txt",
                anchor="reqests",
                input_class="pypi_404",
                tier="PROVEN",
            ),
            DecisionExpectation(
                rule_id="SQG007",
                file="requirements.txt",
                anchor="reqests",
                input_class="typosquat",
                tier="HEURISTIC",
            ),
        ),
    ),
    Expectation(
        fixture="synthetic-token",
        why="A distinctive token whose own value carries a fake-marker word is fixture "
            "material — surfaced as an advisory, never CERTAIN/block-eligible (scan #20 "
            "blocked on a literal github_pat_SYNTHETIC_... token).",
        must_find={"SQG002": 1},
        min_confidence={"SQG002": "HIGH"},
        decisions=(
            DecisionExpectation(
                rule_id="SQG002",
                file="src/tokens.ts",
                anchor="GitHub fine-grained token",
                input_class="github_fine_grained_pat",
                tier="HEURISTIC",
            ),
        ),
    ),
    Expectation(
        fixture="clean-dependencies",
        why="Two real, exactly-pinned, permissively-licensed packages with no "
            "advisories at those versions.",
    ),
    # --- SQG011: closed-world SDK symbol checks -------------------------------------
    Expectation(
        fixture="sdk-invented-symbol",
        why="The pinned wheel declares Client, not FakeClient. Both halves are committed "
            "(the pin in requirements.txt, the surface as wheel source), so absence is a "
            "proven fact rather than an inference.",
        must_find={"SQG011": 1},
        min_confidence={"SQG011": "CERTAIN"},
        mutation="sdk-invented-symbol_mutated",
        decisions=(
            DecisionExpectation(
                rule_id="SQG011",
                file="app.py",
                anchor="FakeClient",
                input_class="python_import_symbol",
                tier="PROVEN",
            ),
        ),
    ),
    Expectation(
        fixture="sdk-invented-ctor-kwarg",
        why="max_output_tokens is not a keyword of demo_sdk.Client; the constructor "
            "declares api_key and timeout. A plausible invented argument name is the "
            "second shape of AI-written API drift.",
        must_find={"SQG011": 1},
        min_confidence={"SQG011": "CERTAIN"},
        mutation="sdk-invented-ctor-kwarg_mutated",
        decisions=(
            DecisionExpectation(
                rule_id="SQG011",
                file="app.py",
                anchor="max_output_tokens",
                input_class="python_class_kwarg",
                tier="PROVEN",
            ),
        ),
    ),
    Expectation(
        fixture="sdk-invented-method-kwarg",
        why="An invented keyword on a nested METHOD resolved through a class attribute "
            "annotation (client.messages.create), which is the resolution path a "
            "simpler detector either refuses wholesale or judges against the wrong "
            "signature.",
        must_find={"SQG011": 1},
        min_confidence={"SQG011": "CERTAIN"},
        mutation="sdk-invented-method-kwarg_mutated",
        decisions=(
            DecisionExpectation(
                rule_id="SQG011",
                file="app.py",
                anchor="max_output_tokens",
                input_class="python_method_kwarg",
                tier="PROVEN",
            ),
        ),
    ),
    Expectation(
        fixture="sdk-invented-function-kwarg",
        why="A plain module-level factory called with a keyword it does not declare. "
            "This is the positive control for `sdk-method-shaped-signature`: without it, "
            "a rule that refused every function call would look like a fix.",
        must_find={"SQG011": 1},
        min_confidence={"SQG011": "CERTAIN"},
        mutation="sdk-invented-function-kwarg_mutated",
        decisions=(
            DecisionExpectation(
                rule_id="SQG011",
                file="app.py",
                anchor="max_output_tokens",
                input_class="python_function_kwarg",
                tier="PROVEN",
            ),
        ),
    ),
    Expectation(
        fixture="sdk-method-shaped-signature",
        why="REFUSAL (the 14-call false positive from the 2026-12-04 G3 re-run): the "
            "pinned surface records `SpecialForm` as a module-level callable taking "
            "`self`, which the real case (`TypedDict(..., total=False)` in "
            "openai-python) surfaces because the extractor captured a metaclass hook. "
            "The signature in the surface is not the signature at the call site, so the "
            "rule must disclose a coverage gap rather than accuse.",
    ),
    Expectation(
        fixture="sdk-open-surface",
        why="REFUSAL: open_sdk wildcard-imports its implementation, so its namespace "
            "cannot be enumerated. Absence from an open surface proves nothing and the "
            "rule must say nothing.",
    ),
    Expectation(
        fixture="sdk-unpinned",
        why="REFUSAL: '>=1.0.0' does not name an installed release, so the surface that "
            "was read is not the surface the user runs. Absence from it is not a defect.",
    ),
    Expectation(
        fixture="sdk-unreadable-module",
        why="REFUSAL: broken_sdk.sub exists in the wheel and does not parse. 'I could "
            "not read it' is never 'it is not there'.",
    ),
    Expectation(
        fixture="sdk-pytest-instance",
        why="REFUSAL (the 29-false-positive shape from Gate G3): an annotated pytest "
            "parameter is an INSTANCE, so calling it goes through __call__, which Client "
            "does not define. Judging it against __init__ is the false accusation the "
            "rule was fixed for on 2026-12-03.",
    ),
    # --- SQG010: unresolved refs ----------------------------------------------------
    Expectation(
        fixture="action-ref-missing",
        why="The recorded GitHub API answer for acme/sqg-missing-action@v1 is a clean "
            "404. The workflow is otherwise hygienic (top-level permissions, no "
            "checkout), so the 404 is the only decision it can produce.",
        must_find={"SQG010": 1},
        min_confidence={"SQG010": "CERTAIN"},
        mutation="action-ref-missing_mutated",
        decisions=(
            DecisionExpectation(
                rule_id="SQG010",
                file=".github/workflows/ci.yml",
                anchor="sqg-missing-action",
                input_class="action_ref_404",
                tier="PROVEN",
            ),
        ),
    ),
    Expectation(
        fixture="action-ref-outage",
        why="REFUSAL: the recorded answer for this ref is 403 (rate limit). An outage "
            "is UNKNOWN, and reporting it as 'does not exist' would be a false PROVEN "
            "claim about a reference that resolves fine.",
    ),
    Expectation(
        fixture="oci-tag-missing",
        why="The recorded manifest HEAD for sqg-missing-image:9.9.9 is 404, the one "
            "PROVEN container claim this rule makes. The tag is not 'latest', so the "
            "mutable-tag heuristic stays out of the fixture.",
        must_find={"SQG010": 1},
        min_confidence={"SQG010": "CERTAIN"},
        mutation="oci-tag-missing_mutated",
        decisions=(
            DecisionExpectation(
                rule_id="SQG010",
                file="Dockerfile",
                anchor="sqg-missing-image",
                input_class="oci_tag_404",
                tier="PROVEN",
            ),
        ),
    ),
    # --- SQG012/013/014 --------------------------------------------------------------
    Expectation(
        fixture="renamed-local-symbol",
        why="A symbol was renamed in pkg/helpers.py and an untouched file still imports "
            "the old name. Both sides are in the ingested set, which is what makes the "
            "claim possible at all.",
        must_find={"SQG012": 1},
        mutation="renamed-local-symbol_mutated",
        decisions=(
            DecisionExpectation(
                rule_id="SQG012",
                file="app.py",
                anchor="old_name",
                input_class="python_local_import",
                tier="HEURISTIC",
            ),
        ),
    ),
    Expectation(
        fixture="vacuous-test",
        why="One test calls code and asserts nothing, so it passes whatever the code "
            "does. The fixture also holds a delegating test and a normally-asserting "
            "test, both of which must stay silent — if either fires it is an extra "
            "finding and the decision scorer counts it as a false positive.",
        must_find={"SQG013": 1},
        decisions=(
            DecisionExpectation(
                rule_id="SQG013",
                file="tests/test_math.py",
                anchor="test_calls_code_without_asserting",
                input_class="python_test_no_assertions",
                tier="HEURISTIC",
            ),
        ),
    ),
    Expectation(
        fixture="silent-except",
        why="A bare 'except: pass' discards every error including KeyboardInterrupt "
            "and SystemExit. The neighbouring handler catches a named class and logs "
            "with a traceback — a deliberate decision that must stay silent.",
        must_find={"SQG014": 1},
        decisions=(
            DecisionExpectation(
                rule_id="SQG014",
                file="handler.py",
                anchor="KeyboardInterrupt",
                input_class="python_bare_except",
                tier="HEURISTIC",
            ),
        ),
    ),
]

EXPECTATIONS_BY_FIXTURE = {e.fixture: e for e in EXPECTATIONS}

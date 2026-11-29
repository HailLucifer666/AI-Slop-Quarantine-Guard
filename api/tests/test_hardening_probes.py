"""CR-HARDENING-GATE probes — the audit's expected failures, now plain regressions.

Provenance: the audit's own probe drafts were not available on disk, so each probe
below was RE-DERIVED against unmodified HEAD 2e584a2 by reading the cited source and
confirming the mechanism by hand. They were committed as ``xfail(strict=True)`` so a
fix PR could not leave them silently passing; every one has since been flipped to a
plain test as its fix landed, and a strict marker now would fail. Controls are plain
tests that must keep passing: a guard is only correct if it also fails to fire where
it should not.

Probes and their mechanisms (all source-confirmed on 2e584a2):

1.  npm alias loses its target version before SQG004 — manifests.parse_package_json
    stores the raw ``npm:<target>@<range>`` spec as the version (manifests.py:153) and
    vulns._pinned_deps drops any value failing _EXACT_SEMVER (vulns.py:186), so an
    advisory-bearing alias never reaches OSV.
2.  The lowercase-colon rule hides real secrets — _NAMESPACED_ID inside
    _looks_nonsecret_value (secrets.py:250) suppresses ANY credential-named assignment
    whose value is lowercase-with-colons, regardless of secret shape.
3.  An OSV outage is indistinguishable from a clean bill — query_osv_batch returns
    None per pin on outage and check_vulnerabilities merges None with [] at
    vulns.py:626; the rule row stays "ran" and the gate reports CLEAN.
4.  A license-registry outage is silent the same way — fetch_license returns None on
    any HTTP failure (licenses.py:104-107) and the consumer continues past it
    (licenses.py:214-216); the scan still reports CLEAN.
5.  The gate ignores non-conclusive rule rows — gate._has_incomplete_failure
    hardcodes ("errored", "timed_out") (gate.py:57-59) instead of coverage's own
    _CONCLUSIVE registry (coverage.py:44), so "partial" and "not_run_disabled" rows
    with zero findings still yield CLEAN (live instance: disabling the secret scanner).
6.  A malformed lockfile reads as a valid empty one — extract_pinned_lockfile swallows
    parse errors into [] (manifests.py:477) with no unresolved/partial signal, so
    SQG004 reports "ran" over a file it never read.
7.  SAST findings carry raw line content into logs/persistence — sast.py:150-151 embed
    ``content.strip()`` in message and evidence unredacted, and worker.py:285 logs the
    message, so a credential on a SAST-flagged line leaks even though SQG002's own
    findings are redacted.

All canary values below are synthetic (invented for these tests); AKIAIOSFODNN7REALKEY
is the repo's existing documented-example key (test_scan.py).
"""

import json

import pytest

from app.config import settings
from app.coverage import CAPABILITIES, NOT_APPLICABLE, PARTIAL, RAN, RuleCoverage, summarize
from app.gate import GateInput, Verdict, decide
from app.scan import run_scan

# A synthetic high-entropy credential body. Only _NAMESPACED_ID suppresses the
# probe-2 value today (it is not a URL/env-ref/slug/reverse-DNS, has no
# nonsecret word, and its entropy clears the 2.7 bits/char floor) — which is
# what makes the probe single-attribution.
CANARY_SECRET = "ks93hw2mfb30xqz5va8lk4"

# A credential-shaped canary for the redaction probe. Unlike CANARY_SECRET (a generic
# high-entropy body used to prove SQG002's value checks), this one is recognisable as a
# credential by format, which is the class the redaction boundary promises to mask.
AWS_CANARY = "AKIAIOSFODNN7REALKEY"

# Minimal OSV advisory record: survives _is_informational (no informational mark)
# and carries an id so a finding can be built.
_OSV_ADVISORY = {"id": "GHSA-0000-test-probe", "affected": [], "database_specific": {}}


def _clean_stubs(recorded_pins=None):
    """Offline stubs every probe/ control uses: registry exists, no vulns, MIT."""
    recorded = recorded_pins if recorded_pins is not None else []

    async def exists(_ecosystem, _name, _client=None):
        from app.registries import Existence

        return Existence.EXISTS

    async def batch(pins, _client=None):
        recorded.extend(pins)
        return {p: [] for p in pins}

    async def license(_ecosystem, _name, _client=None):
        return "MIT"

    return {"check_exists": exists, "query_batch": batch, "fetch_license": license}


def _full_coverage(overrides=None):
    """A complete, policy-versioned coverage summary for the gate-level controls.

    The gate no longer accepts a single hand-written row: it recomputes from the
    required-rule registry, so a control must provide every required rule exactly
    once. ``overrides`` replaces one rule's status to probe a specific state.
    """
    overrides = overrides or {}
    return summarize(
        [
            RuleCoverage(rid, CAPABILITIES[rid].title, overrides.get(rid, RAN))
            for rid in CAPABILITIES
        ]
    )


# --- probe 1: npm alias loses its target version before SQG004 --------------------


# PHASE 1 FIX FLIPPED (2026-11-30): #47's second commit resolves an npm alias to
# (target, declared range), so an exact alias pin reaches OSV. Verified passing with
# --runxfail on the rebased branch before the strict marker was removed; the negative
# controls below still pin the label-is-not-a-package and direct-pin behaviours.
@pytest.mark.asyncio
async def test_probe_alias_pin_reaches_osv_with_target_and_version():
    recorded_pins: list = []
    files = {
        "package.json": json.dumps({"dependencies": {"typescript-7": "npm:typescript@7.0.2"}})
    }

    async def batch(pins, _client=None):
        recorded_pins.extend(pins)
        return {p: [_OSV_ADVISORY] for p in pins}

    stubs = _clean_stubs()
    stubs["query_batch"] = batch
    result = await run_scan(files, overrides=stubs)

    # The alias target + version must be queried and produce a finding.
    assert ("npm", "typescript", "7.0.2") in recorded_pins, (
        f"alias pin never queried; queried={recorded_pins!r}"
    )
    assert any(f["rule_id"] == "SQG004" for f in result["findings"])


@pytest.mark.asyncio
async def test_control_direct_pin_still_reaches_osv():
    """Negative control for probe 1: a plain exact pin must keep producing a
    finding — the alias fix must not break the ordinary channel."""
    recorded_pins: list = []
    files = {"package.json": json.dumps({"dependencies": {"typescript": "7.0.2"}})}

    async def batch(pins, _client=None):
        recorded_pins.extend(pins)
        return {p: [_OSV_ADVISORY] for p in pins}

    stubs = _clean_stubs()
    stubs["query_batch"] = batch
    result = await run_scan(files, overrides=stubs)

    assert ("npm", "typescript", "7.0.2") in recorded_pins
    assert any(f["rule_id"] == "SQG004" for f in result["findings"])


@pytest.mark.asyncio
async def test_control_alias_label_is_never_queried_as_a_package():
    """Keeper for the PR #47 fix: the alias LABEL (typescript-7) must stay silent —
    no existence query against it, no SQG001 hallucinated-package finding."""
    recorded_names: list = []
    files = {
        "package.json": json.dumps({"dependencies": {"typescript-7": "npm:typescript@7.0.2"}})
    }

    async def exists(ecosystem, name, _client=None):
        recorded_names.append(name)
        from app.registries import Existence

        return Existence.EXISTS

    stubs = _clean_stubs()
    stubs["check_exists"] = exists
    result = await run_scan(files, overrides=stubs)

    assert "typescript-7" not in recorded_names
    assert not any(f["rule_id"] == "SQG001" for f in result["findings"])


# --- probe 2: the lowercase-colon rule hides real secrets --------------------------


# PHASE 1 FIX FLIPPED (2026-11-29): _looks_nonsecret_value now takes the
# assignment name and only suppresses namespaced values with corroborating
# evidence — an explicit reference name (_key/_id/_path family sans credential
# head), or letters-only segments under a non-head name. Digit-bearing values
# under generic or credential-head names surface. Mutation probes for this flip
# (run 2026-11-29, each red before restore):
#   (a) _is_reference_name → False → test_reference_name_with_random_index_
#       stays_suppressed (test_secrets.py) fails;
#   (b) letters-only branch removed → test_letters_only_config_path_stays_
#       suppressed (test_secrets.py) fails;
#   (c) reverting to unconditional suppression → this test fails.
@pytest.mark.asyncio
async def test_probe_colon_separated_credential_is_still_surfaced():
    files = {"app/auth.py": f'db_password = "primary:{CANARY_SECRET}"\n'}
    result = await run_scan(files)

    sqg002 = [f for f in result["findings"] if f["rule_id"] == "SQG002"]
    assert sqg002, "colon-shaped real credential suppressed by _NAMESPACED_ID"
    # And the surfaced finding must not echo the raw secret (same bar SQG002's
    # CERTAIN tier already meets).
    assert CANARY_SECRET not in json.dumps(result)


@pytest.mark.asyncio
async def test_control_cache_key_reference_stays_suppressed():
    """Keeper for the original scan #38 case: a namespaced cache-key reference
    (`wikipedia_enterprise:access_token`) is a storage location, not a secret —
    it must STAY suppressed after the fix."""
    files = {"app/cache.py": 'REDIS_TOKEN_KEY = "wikipedia_enterprise:access_token"\n'}
    result = await run_scan(files)
    assert not any(f["rule_id"] == "SQG002" for f in result["findings"])


@pytest.mark.asyncio
async def test_control_sequential_placeholder_stays_suppressed():
    files = {"app/dev.py": 'password = "1234567890"\n'}
    result = await run_scan(files)
    assert not any(f["rule_id"] == "SQG002" for f in result["findings"])


@pytest.mark.asyncio
async def test_control_certain_tier_unaffected_by_value_checks():
    """Distinctive tokens (AKIA…) never consult the value-level nonsecret checks —
    pin that whatever changes in _looks_nonsecret_value keeps the CERTAIN tier."""
    files = {"app/config.py": 'AWS_KEY = "AKIAIOSFODNN7REALKEY"\n'}
    result = await run_scan(files)
    sqg002 = [f for f in result["findings"] if f["rule_id"] == "SQG002"]
    assert sqg002
    assert not any(f.get("block_eligible") is False for f in sqg002)


# --- probe 3: an OSV outage is indistinguishable from clean ------------------------


# PHASE 2 FIX FLIPPED (2026-11-30): provider outcomes now propagate as sticky
# partial coverage, so the outage no longer reads as "queried, nothing found".
@pytest.mark.asyncio
async def test_probe_osv_outage_is_not_reported_clean():
    files = {"package.json": json.dumps({"dependencies": {"typescript": "7.0.2"}})}

    async def outage(pins, _client=None):
        # Exactly the shape query_osv_batch returns when OSV is unreachable.
        return {p: None for p in pins}

    stubs = _clean_stubs()
    stubs["query_batch"] = outage
    result = await run_scan(files, overrides=stubs)

    assert result["verdict"] == "UNVERIFIED", (
        f"OSV outage reported as {result['verdict']}; SQG004 row: "
        f"{[r for r in result['coverage']['rules'] if r['rule_id'] == 'SQG004']}"
    )


@pytest.mark.asyncio
async def test_control_genuinely_clean_osv_answer_still_clean():
    """Negative control for probe 3: a real [] per pin (queried, nothing found)
    must keep reporting CLEAN — the outage fix must not turn clean answers gray."""
    files = {"package.json": json.dumps({"dependencies": {"typescript": "7.0.2"}})}
    result = await run_scan(files, overrides=_clean_stubs())
    assert result["verdict"] == "CLEAN"


# --- probe 4: a license-registry outage is silent the same way ---------------------


# PHASE 2 FIX FLIPPED (2026-11-30): a license fetch failure is now a sticky
# partial result, not "checked, no copyleft found".
@pytest.mark.asyncio
async def test_probe_license_outage_is_not_reported_clean():
    files = {"package.json": json.dumps({"dependencies": {"left-pad": "1.3.0"}})}

    async def outage(_ecosystem, _name, _client=None):
        return None  # unreachable — indistinguishable from 'no license' today

    stubs = _clean_stubs()
    stubs["fetch_license"] = outage
    result = await run_scan(files, overrides=stubs)

    assert result["verdict"] == "UNVERIFIED", f"license outage reported as {result['verdict']}"


@pytest.mark.asyncio
async def test_control_copyleft_license_still_surfaced():
    """Negative control for probe 4: the license channel itself must keep working
    when the registry answers."""
    files = {"package.json": json.dumps({"dependencies": {"left-pad": "1.3.0"}})}

    async def gpl(_ecosystem, _name, _client=None):
        return "GPL-3.0-only"

    stubs = _clean_stubs()
    stubs["fetch_license"] = gpl
    result = await run_scan(files, overrides=stubs)
    assert any(f["rule_id"] == "SQG005" for f in result["findings"])


# --- probe 5: the gate ignores non-conclusive rule rows -----------------------------


# PHASE 2 FIX FLIPPED (2026-11-30): the gate now derives conclusiveness from the
# coverage registry, so a partial row with zero findings is UNVERIFIED.
def test_probe_partial_rule_row_is_not_clean():
    assert decide(
        GateInput(findings=[], coverage=_full_coverage({"SQG004": PARTIAL}))
    ) is Verdict.UNVERIFIED


# PHASE 2 FIX FLIPPED (2026-11-30): a disabled analyzer is a non-conclusive row
# under the required-rule registry, so switching SQG002 off cannot produce green.
@pytest.mark.asyncio
async def test_probe_disabled_secret_scanner_is_not_clean(monkeypatch):
    monkeypatch.setattr(settings, "disabled_analyzers", "SQG002")
    files = {"app/config.py": 'AWS_KEY = "AKIAIOSFODNN7REALKEY"\n'}
    result = await run_scan(files, overrides=_clean_stubs())
    assert result["verdict"] == "UNVERIFIED", (
        f"disabled secret scanner reported as {result['verdict']}; "
        f"coverage.clean={result['coverage']['clean']}"
    )


def test_control_errored_rule_row_is_still_unverified():
    """Keeper: an errored applicable rule is incomplete even beside seven clean ones."""
    assert (
        decide(GateInput(findings=[], coverage=_full_coverage({"SQG004": "errored"})))
        is Verdict.UNVERIFIED
    )


def test_control_all_conclusive_zero_findings_is_clean():
    assert decide(GateInput(findings=[], coverage=_full_coverage())) is Verdict.CLEAN


def test_control_not_applicable_rule_does_not_disqualify_clean():
    """A rule with nothing to read in this repo is not a failure; the applicable
    rules still have to be conclusive."""
    assert (
        decide(
            GateInput(findings=[], coverage=_full_coverage({"SQG009": NOT_APPLICABLE}))
        )
        is Verdict.CLEAN
    )


def test_control_all_not_applicable_is_not_clean():
    """A repo with nothing for any check to read has proven nothing, so it is
    inconclusive rather than clean."""
    cov = summarize(
        [
            RuleCoverage(rid, CAPABILITIES[rid].title, NOT_APPLICABLE)
            for rid in CAPABILITIES
        ]
    )
    assert decide(GateInput(findings=[], coverage=cov)) is Verdict.UNVERIFIED


# --- probe 6: a malformed lockfile reads as a valid empty one -----------------------


# PHASE 2 FIX FLIPPED (2026-11-30): a recognized-but-unreadable lockfile is now an
# explicit parse failure and makes the rule partial.
@pytest.mark.asyncio
async def test_probe_malformed_lockfile_is_not_reported_clean():
    files = {
        "package.json": json.dumps({"dependencies": {"lodash": "4.17.21"}}),
        # Truncated mid-entry: a real parser error, not an empty schema.
        "package-lock.json": '{"name": "x", "lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.2',
        "app/main.py": "import lodash\n",
    }
    result = await run_scan(files, overrides=_clean_stubs())

    assert result["verdict"] == "UNVERIFIED", (
        f"corrupted lockfile reported as {result['verdict']}; SQG004 row: "
        f"{[r for r in result['coverage']['rules'] if r['rule_id'] == 'SQG004']}"
    )


@pytest.mark.asyncio
async def test_control_valid_lockfile_still_clean():
    """Negative control for probe 6: a VALID lockfile (parseable, pins resolve,
    nothing vulnerable) must keep reporting CLEAN — the malformed-file fix must
    distinguish 'read and empty/checked' from 'could not read'."""
    files = {
        "package.json": json.dumps({"dependencies": {"lodash": "4.17.21"}}),
        "package-lock.json": json.dumps(
            {
                "name": "x",
                "lockfileVersion": 3,
                "packages": {"node_modules/lodash": {"version": "4.17.21"}},
            }
        ),
        "app/main.py": "import lodash\n",
    }
    result = await run_scan(files, overrides=_clean_stubs())
    assert result["verdict"] == "CLEAN"


# --- probe 7: SAST findings carry raw line content into logs/persistence ------------


# PHASE 3 FIX FLIPPED (2026-11-30): findings are redacted at the canonical boundary
# before hashing, logging or persistence, so the raw line no longer reaches any sink.
# The canary is a recognisable credential (AWS key) by design: the boundary masks
# credential-shaped spans, not arbitrary high-entropy strings, because masking every
# random literal would destroy the evidence a SAST finding exists to show.
@pytest.mark.asyncio
async def test_probe_sast_finding_does_not_echo_raw_line_content():
    files = {"app/legacy.py": f"eval(\"login('svc', '{AWS_CANARY}')\")\n"}
    result = await run_scan(files)

    # Attribution guard: the SAST path must have fired at all, else the
    # redaction assertion would pass vacuously.
    assert any(f["rule_id"] == "SQG006" for f in result["findings"]), (
        "SAST did not flag the eval line — probe fixture broken"
    )
    # No field of the serialized report may carry the raw canary.
    assert AWS_CANARY not in json.dumps(result)


@pytest.mark.asyncio
async def test_control_sqg002_own_findings_are_redacted():
    """Keeper: SQG002's own findings are redacted (head...tail form). Probe 7 brings
    the rest of the estate up to the same standard."""
    files = {"app/config.py": 'AWS_KEY = "AKIAIOSFODNN7REALKEY"\n'}
    result = await run_scan(files)
    assert any(f["rule_id"] == "SQG002" for f in result["findings"])
    assert "AKIAIOSFODNN7REALKEY" not in json.dumps(result)

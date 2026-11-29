"""Phase 2 provider-outcome regressions (CR-HARDENING findings 3 and 5).

An OSV or license-provider non-answer is not an empty result. These tests assert
the analyzer row becomes PARTIAL with a machine-readable issue, while a genuine
empty provider answer remains conclusive. The gate's UNVERIFIED consequence is
pinned by the following strict-gate slice.

Mutation probes, both run 2026-11-29 and red before restore:
(a) ``note_analyzer_issues()`` returned early -> OSV, license, cap and
    advisory-plus-uncertainty coverage assertions failed;
(b) SQG004's ``unknown_pins`` forced to ``[]`` -> only the OSV outage and
    advisory-plus-uncertainty assertions failed, isolating the provider report.
"""

import json

import pytest

from app.analyzers.licenses import check_licenses
from app.analyzers.vulns import _MAX_PINS, check_vulnerabilities
from app.scan import run_scan


_OSV_ADVISORY = {"id": "GHSA-0000-provider-test", "affected": [], "database_specific": {}}


def _stubs(*, query_batch=None, fetch_license=None):
    async def exists(_ecosystem, _name, _client=None):
        from app.registries import Existence

        return Existence.EXISTS

    async def batch(pins, _client=None):
        return {p: [] for p in pins}

    async def license(_ecosystem, _name, _client=None):
        return "MIT"

    return {
        "check_exists": exists,
        "query_batch": query_batch or batch,
        "fetch_license": fetch_license or license,
    }


def _row(result, rule_id):
    return next(row for row in result["coverage"]["rules"] if row["rule_id"] == rule_id)


@pytest.mark.asyncio
async def test_osv_outage_marks_vulnerability_coverage_partial():
    files = {"package.json": json.dumps({"dependencies": {"typescript": "7.0.2"}})}

    async def outage(pins, _client=None):
        return {p: None for p in pins}

    result = await run_scan(files, overrides=_stubs(query_batch=outage))
    row = _row(result, "SQG004")
    assert row["status"] == "partial"
    assert "osv_unavailable" in row["detail"]
    assert result["coverage"]["fully_covered"] is False
    assert result["coverage"]["clean"] is False


@pytest.mark.asyncio
async def test_verified_empty_osv_answer_is_conclusive():
    files = {"package.json": json.dumps({"dependencies": {"typescript": "7.0.2"}})}
    result = await run_scan(files, overrides=_stubs())
    row = _row(result, "SQG004")
    assert row["status"] == "ran"
    assert "osv_unavailable" not in row["detail"]


@pytest.mark.asyncio
async def test_license_metadata_failure_marks_license_coverage_partial():
    files = {"package.json": json.dumps({"dependencies": {"left-pad": "1.3.0"}})}

    async def unavailable(_ecosystem, _name, _client=None):
        return None

    result = await run_scan(files, overrides=_stubs(fetch_license=unavailable))
    row = _row(result, "SQG005")
    assert row["status"] == "partial"
    assert "license_metadata_unavailable" in row["detail"]


@pytest.mark.asyncio
async def test_answered_copyleft_license_still_emits_a_finding():
    files = {"package.json": json.dumps({"dependencies": {"left-pad": "1.3.0"}})}

    async def gpl(_ecosystem, _name, _client=None):
        return "GPL-3.0-only"

    result = await run_scan(files, overrides=_stubs(fetch_license=gpl))
    assert any(f["rule_id"] == "SQG005" for f in result["findings"])
    assert _row(result, "SQG005")["status"] == "ran"


@pytest.mark.asyncio
async def test_dependency_cap_is_recorded_as_partial_coverage():
    # A valid v3 lockfile with one more pin than SQG004 is allowed to check.
    packages = {
        f"node_modules/pkg{i}": {"version": "1.0.0"}
        for i in range(_MAX_PINS + 1)
    }
    files = {
        "package.json": json.dumps({"dependencies": {"pkg0": "1.0.0"}}),
        "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": packages}),
    }
    result = await run_scan(files, overrides=_stubs())

    row = _row(result, "SQG004")
    assert row["status"] == "partial"
    assert "dependency_cap_truncated" in row["detail"]
    assert "1 dependency pin(s)" in row["detail"] or "1 unique dependency pin(s)" in row["detail"]


@pytest.mark.asyncio
async def test_osv_advisory_still_wins_over_provider_uncertainty_elsewhere():
    files = {
        "package.json": json.dumps(
            {"dependencies": {"vulnerable": "1.0.0", "unknown-provider": "2.0.0"}}
        )
    }

    async def partial_answer(pins, _client=None):
        return {
            p: ([_OSV_ADVISORY] if p[1] == "vulnerable" else None)
            for p in pins
        }

    result = await run_scan(files, overrides=_stubs(query_batch=partial_answer))
    assert any(f["rule_id"] == "SQG004" for f in result["findings"])
    assert _row(result, "SQG004")["status"] == "partial"


@pytest.mark.asyncio
async def test_vulnerability_manifest_fetch_failure_is_an_issue_not_silence():
    async def missing(_repo, _path, _ref, _token):
        return None

    async def never_called(_pins, _client=None):
        raise AssertionError("OSV must not be called when no manifest was fetched")

    context = {
        "repo": "owner/repo",
        "head_sha": "abc123",
        "token": "token",
        "mode": "pr",
        "added_by_file": {"package.json": [(1, '{"dependencies": {"x": "1.0.0"}}')]},
        "coverage_issues": [],
    }
    findings = await check_vulnerabilities(
        "", context, fetch_file=missing, query_batch=never_called
    )
    assert findings == []
    assert any(issue.code == "manifest_fetch_failed" for issue in context["coverage_issues"])


@pytest.mark.asyncio
async def test_license_manifest_fetch_failure_is_an_issue_not_silence():
    async def missing(_repo, _path, _ref, _token):
        return None

    async def never_called(_ecosystem, _name, _client=None):
        raise AssertionError("license registry must not be called with no manifest")

    context = {
        "repo": "owner/repo",
        "head_sha": "abc123",
        "token": "token",
        "mode": "pr",
        "added_by_file": {"package.json": [(1, '{"dependencies": {"x": "1.0.0"}}')]},
        "coverage_issues": [],
    }
    findings = await check_licenses(
        "", context, fetch_file=missing, fetch_license=never_called
    )
    assert findings == []
    assert any(issue.code == "manifest_fetch_failed" for issue in context["coverage_issues"])

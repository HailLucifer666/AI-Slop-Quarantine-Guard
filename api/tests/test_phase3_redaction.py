"""Phase 3 redaction-boundary regressions (CR-HARDENING finding 7).

SQG002 redacts its own finding, but other analyzers used to carry the raw source
line. A credential sharing a line with eval/TODO therefore reached logs, stored
findings, API responses, PR output and the LLM. These tests require one shared
boundary to sanitize every finding before hashing or any output sink.

Mutation probes, both run 2026-11-29 and red before restore:
(a) finalize() skipped redact_finding() -> both composite findings and the
    fingerprint-before-hash test leaked the canary;
(b) SQG002's test/example path suppression restored -> the .env.local and
    test/Compose high-entropy credential tests failed.
"""

import json
import logging

import pytest

from app.analyzers.base import Confidence, Evidence, Finding, finalize
from app.crew.explainer import _build_prompt
from app.redaction import RedactingFormatter, redact_text, sanitize_url_origin
from app.scan import run_scan


CANARY = "AKIAZZZZ123456789012"
PRIVATE_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA1234567890abcdefghijklmnopqrstuvwxyzABCDEF\n"
    "-----END RSA PRIVATE KEY-----"
)


@pytest.mark.parametrize(
    "source,rule_id",
    [
        (f"eval(\"login('svc', '{CANARY}')\")", "SQG006"),
        (f"# TODO: rotate {CANARY} before release", "SQG003"),
    ],
)
@pytest.mark.asyncio
async def test_composite_line_secret_is_absent_from_the_whole_result(source, rule_id):
    result = await run_scan({"app/code.py": source + "\n"})
    assert any(f["rule_id"] == rule_id for f in result["findings"]), "probe fixture did not fire"
    assert CANARY not in json.dumps(result)


@pytest.mark.asyncio
async def test_ordinary_sast_evidence_is_not_over_redacted():
    result = await run_scan({"app/code.py": "eval(user_input)\n"})
    finding = next(f for f in result["findings"] if f["rule_id"] == "SQG006")
    assert "eval(user_input)" in finding["evidence"]["snippet"]
    assert "REDACTED" not in finding["evidence"]["snippet"]


def test_redact_text_covers_tokens_assignments_urls_and_key_material():
    text = (
        f"token={CANARY} password=\"prod:supersecret\"\n"
        '{"password": "json-secret-9f3k"}\n'
        "redis://admin:redis-secret@example.test:6379/0\n"
        f"{PRIVATE_KEY}"
    )
    redacted = redact_text(text)
    for raw in (CANARY, "prod:supersecret", "json-secret-9f3k", "redis-secret", "MIIEowIBAAKCAQEA"):
        assert raw not in redacted
    assert "[REDACTED" in redacted


def test_sanitize_url_origin_removes_userinfo_and_query():
    origin = sanitize_url_origin(
        "redis://admin:redis-secret@redis.example.test:6379/0?password=also-secret"
    )
    assert origin == "redis://redis.example.test:6379/0"
    assert "redis-secret" not in origin and "also-secret" not in origin


def test_logging_formatter_redacts_exception_text():
    formatter = RedactingFormatter("%(message)s")
    record = logging.LogRecord(
        "test", logging.ERROR, __file__, 1,
        "connection failed for redis://admin:redis-secret@host:6379 and %s",
        (CANARY,), None,
    )
    rendered = formatter.format(record)
    assert "redis-secret" not in rendered
    assert CANARY not in rendered


def test_llm_prompt_contains_no_source_evidence_or_raw_secret():
    finding = {
        "rule_id": "SQG006",
        "category": "sast",
        "confidence": "HIGH",
        "file_path": "app/code.py",
        "line_start": 1,
        "message": f"eval at line 1: eval('{CANARY}')",
        "evidence": {"snippet": f"eval('{CANARY}')"},
        "fix_suggestion": f"remove {CANARY}",
    }
    prompt = _build_prompt(finding)
    assert CANARY not in prompt
    assert "Offending line" not in prompt
    assert "[REDACTED" in prompt


def test_fingerprint_and_evidence_hash_are_derived_after_redaction():
    other_canary = "AKIAYYYY123456789012"

    def finding(secret: str) -> Finding:
        return Finding(
            category="sast",
            confidence=Confidence.HIGH,
            block_eligible=False,
            file_path="app/code.py",
            line_start=7,
            line_end=7,
            message=f"eval at line 7: eval('{secret}')",
            evidence=Evidence(snippet=f"eval('{secret}')"),
            tool="regex",
            rule_id="SQG006",
        )

    first, second = finalize([finding(CANARY), finding(other_canary)])
    assert CANARY not in json.dumps(first.__dict__, default=str)
    assert other_canary not in json.dumps(second.__dict__, default=str)
    # Identical position/rule, different secrets: only raw-derived hashes would differ.
    assert first.fingerprint == second.fingerprint
    assert first.evidence_hash == second.evidence_hash

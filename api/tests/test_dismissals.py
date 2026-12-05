"""Dismissals: a user's claim must never move the gate, only an adjudicator's verdict.

The product's promise is "never a false block", and its blocking licence is a measured
ledger. So the dangerous thing here is not a forgotten endpoint — it is a shortcut from
"I disagree with this finding" to "this rule's precision just dropped". Every test below
either pins that the shortcut does not exist, or pins the arithmetic when a real verdict
arrives.

Sabotage probes (run 2026-12-03):
  (a) apply `pending` as if it were `confirmed_fp` in `recalibrate`
      -> test_a_pending_dismissal_moves_nothing RED;
  (b) drop the LCB comparison in `recalibrate`
      -> test_a_confirmed_fp_that_breaks_the_lcb_is_audited RED;
  (c) let `adjudicate_dismissal` overwrite a verdict
      -> test_a_second_verdict_is_refused RED.
"""

import asyncio

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from app import api_security, store
from app.calibration import (
    CalibrationConfig,
    CalibrationLedger,
    StratumStats,
)
from app.db.models import Base
from app.dismissals import DismissalFact, recalibrate


@pytest_asyncio.fixture
async def dismissal_store(tmp_path, monkeypatch):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'dismissals.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(store, "async_session", factory)
    yield
    await engine.dispose()


def _ledger(tp: int, fp: int, rule: str = "SQG001", input_class: str = "npm_semver"):
    return CalibrationLedger({
        (rule, input_class): StratumStats(
            rule_id=rule, input_class=input_class,
            true_positives=tp, false_positives=fp,
        )
    })


# --- the arithmetic ---------------------------------------------------------------


def test_a_pending_dismissal_moves_nothing():
    result = recalibrate(
        _ledger(100, 0),
        [DismissalFact(status="pending", rule_id="SQG001", input_class="npm_semver")],
    )
    stats = result.ledger.strata[("SQG001", "npm_semver")]
    assert (stats.true_positives, stats.false_positives) == (100, 0)
    assert result.applied == 0


def test_a_rejected_dismissal_moves_nothing():
    result = recalibrate(
        _ledger(100, 0),
        [DismissalFact(status="rejected", rule_id="SQG001", input_class="npm_semver")],
    )
    assert result.ledger.strata[("SQG001", "npm_semver")].false_positives == 0
    assert result.applied == 0


def test_a_confirmed_false_positive_moves_tp_to_fp():
    result = recalibrate(
        _ledger(100, 0),
        [DismissalFact(status="confirmed_fp", rule_id="SQG001", input_class="npm_semver")],
    )
    stats = result.ledger.strata[("SQG001", "npm_semver")]
    # The decision happened and was wrong: it stays in the denominator as an fp. It is
    # NOT deleted, which would turn 97% into 100% by forgetting.
    assert (stats.true_positives, stats.false_positives) == (99, 1)
    assert stats.samples == 100
    assert result.applied == 1


def test_a_confirmed_fp_with_no_stratum_is_reported_not_guessed():
    result = recalibrate(
        _ledger(100, 0),
        [DismissalFact(status="confirmed_fp", rule_id="", input_class="")],
    )
    assert result.applied == 0
    assert result.unattributed == 1
    assert result.ledger.strata[("SQG001", "npm_semver")].false_positives == 0


def test_a_confirmed_fp_that_breaks_the_lcb_is_audited():
    # 73/73 clears the 0.95 floor; 72/73 does not. One confirmed false positive is
    # enough to take the licence away, which is the "blocking is lost quickly" half of
    # the design.
    ledger = _ledger(73, 0)
    cfg = CalibrationConfig()
    assert ledger.stratum_passes_lcb("SQG001", "npm_semver", cfg) is True
    result = recalibrate(
        ledger,
        [DismissalFact(status="confirmed_fp", rule_id="SQG001", input_class="npm_semver")],
        cfg,
    )
    assert result.ledger.stratum_passes_lcb("SQG001", "npm_semver", cfg) is False
    assert len(result.breaker_events) == 1
    event = result.breaker_events[0]
    assert event.rule_id == "SQG001"
    assert event.lcb_before > event.lcb_after
    assert event.lcb_after < cfg.min_block_precision_lcb
    assert "blocking_disabled" not in event.to_detail()  # detail is data, not the action


def test_a_confirmed_fp_that_does_not_break_the_lcb_raises_no_event():
    result = recalibrate(
        _ledger(200, 0),
        [DismissalFact(status="confirmed_fp", rule_id="SQG001", input_class="npm_semver")],
    )
    assert result.breaker_events == []


# --- the store --------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_dismissal_is_idempotent_for_the_same_actor(dismissal_store):
    first = await store.create_dismissal(
        1, "abc", "false_positive", actor="alice", rule_id="SQG001",
        input_class="npm_semver",
    )
    second = await store.create_dismissal(
        1, "abc", "false_positive", actor="alice", rule_id="SQG001",
        input_class="npm_semver",
    )
    assert first["id"] == second["id"]
    assert len(await store.list_dismissals()) == 1


@pytest.mark.asyncio
async def test_a_second_verdict_is_refused(dismissal_store):
    row = await store.create_dismissal(1, "abc", "false_positive", actor="alice")
    await store.adjudicate_dismissal(row["id"], "confirmed_fp", adjudicator="bob")
    with pytest.raises(ValueError, match="already"):
        await store.adjudicate_dismissal(row["id"], "rejected", adjudicator="carol")


@pytest.mark.asyncio
async def test_adjudication_refuses_a_non_verdict_status(dismissal_store):
    row = await store.create_dismissal(1, "abc", "false_positive", actor="alice")
    with pytest.raises(ValueError, match="not an adjudication verdict"):
        await store.adjudicate_dismissal(row["id"], "pending", adjudicator="bob")


@pytest.mark.asyncio
async def test_dismissal_facts_are_what_calibration_sees(dismissal_store):
    row = await store.create_dismissal(
        1, "abc", "false_positive", actor="alice", rule_id="SQG001",
        input_class="npm_semver",
    )
    await store.adjudicate_dismissal(row["id"], "confirmed_fp", adjudicator="bob")
    facts = [DismissalFact(**fact) for fact in await store.dismissal_facts()]
    result = recalibrate(_ledger(10, 0), facts)
    assert result.applied == 1
    assert result.ledger.strata[("SQG001", "npm_semver")].false_positives == 1


# --- the role gate ----------------------------------------------------------------


def test_adjudication_refuses_when_the_key_is_unset(monkeypatch):
    from fastapi import HTTPException

    monkeypatch.setattr(api_security.settings, "admin_api_key", "")
    with pytest.raises(HTTPException) as excinfo:
        asyncio.run(api_security.require_adjudicator(x_admin_key="", x_actor=""))
    assert excinfo.value.status_code == 503


def test_adjudication_refuses_a_wrong_key(monkeypatch):
    from fastapi import HTTPException

    monkeypatch.setattr(api_security.settings, "admin_api_key", "s3cret-admin-key")
    with pytest.raises(HTTPException) as excinfo:
        asyncio.run(
            api_security.require_adjudicator(x_admin_key="wrong", x_actor="bob")
        )
    assert excinfo.value.status_code == 403


def test_adjudication_returns_the_actor_when_the_key_matches(monkeypatch):
    monkeypatch.setattr(api_security.settings, "admin_api_key", "s3cret-admin-key")
    actor = asyncio.run(
        api_security.require_adjudicator(x_admin_key="s3cret-admin-key", x_actor=" bob ")
    )
    assert actor == "bob"


def test_adjudication_defaults_the_actor_when_absent(monkeypatch):
    monkeypatch.setattr(api_security.settings, "admin_api_key", "s3cret-admin-key")
    actor = asyncio.run(
        api_security.require_adjudicator(x_admin_key="s3cret-admin-key", x_actor="")
    )
    assert actor == "admin"


# --- the API shape ----------------------------------------------------------------
#
# The router is where the two credentials meet, so it gets its own tests: a reporter
# must be able to record a claim, and must NOT be able to move the ledger by doing so.

import json  # noqa: E402 — appended section, kept local to the API tests

from httpx import ASGITransport, AsyncClient  # noqa: E402

from app import main  # noqa: E402
from app.db.models import Scan  # noqa: E402


FINDING = {
    "rule_id": "SQG011",
    "category": "api_usage",
    "confidence": "CERTAIN",
    "fingerprint": "fp-abc",
    "input_class": "python_import_symbol",
    "file_path": "app/main.py",
    "line_start": 3,
    "line_end": 3,
    "message": "x",
    "tier": "PROVEN",
}


@pytest_asyncio.fixture
async def api(tmp_path, monkeypatch):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'api.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(store, "async_session", factory)
    monkeypatch.setattr(api_security.settings, "admin_api_key", "s3cret-admin-key")

    async with factory() as session:
        session.add(Scan(
            source="local", ref="/x", status="completed",
            findings_json=json.dumps([FINDING]),
        ))
        await session.commit()

    transport = ASGITransport(app=main.app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client
    await engine.dispose()


@pytest.mark.asyncio
async def test_dismissing_an_unknown_fingerprint_is_refused(api):
    resp = await api.post(
        "/api/scans/1/findings/not-a-fingerprint/dismiss",
        json={"reason_code": "false_positive"},
    )
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_an_unknown_reason_code_is_refused(api):
    resp = await api.post(
        "/api/scans/1/findings/fp-abc/dismiss",
        json={"reason_code": "because"},
    )
    assert resp.status_code == 422
    assert "false_positive" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_a_reporter_records_a_claim_and_moves_nothing(api):
    resp = await api.post(
        "/api/scans/1/findings/fp-abc/dismiss",
        json={"reason_code": "false_positive", "actor": "alice"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["dismissal"]["adjudication_status"] == "pending"
    assert body["adjudication_required"] is True
    # The finding's stratum is copied so a later verdict has somewhere to land.
    assert body["dismissal"]["rule_id"] == "SQG011"
    assert body["dismissal"]["input_class"] == "python_import_symbol"

    facts = [DismissalFact(**fact) for fact in await store.dismissal_facts()]
    result = recalibrate(_ledger(10, 0, rule="SQG011", input_class="python_import_symbol"), facts)
    assert result.applied == 0
    assert result.ledger.strata[("SQG011", "python_import_symbol")].false_positives == 0


async def _dismissed(api, actor: str = "alice") -> dict:
    """A dismissal created through the API, so its stratum is copied from the finding."""
    resp = await api.post(
        "/api/scans/1/findings/fp-abc/dismiss",
        json={"reason_code": "false_positive", "actor": actor},
    )
    assert resp.status_code == 200
    return resp.json()["dismissal"]


@pytest.mark.asyncio
async def test_adjudication_without_the_admin_key_is_a_503(api, monkeypatch):
    row = await _dismissed(api)
    monkeypatch.setattr(api_security.settings, "admin_api_key", "")
    resp = await api.post(
        f"/api/admin/dismissals/{row['id']}/adjudicate",
        json={"status": "confirmed_fp"},
        headers={"X-Admin-Key": "anything"},
    )
    assert resp.status_code == 503


@pytest.mark.asyncio
async def test_adjudication_with_the_wrong_key_is_a_403(api):
    row = await _dismissed(api)
    resp = await api.post(
        f"/api/admin/dismissals/{row['id']}/adjudicate",
        json={"status": "confirmed_fp"},
        headers={"X-Admin-Key": "wrong"},
    )
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_adjudication_with_the_admin_key_applies_the_verdict(api):
    row = await _dismissed(api)
    resp = await api.post(
        f"/api/admin/dismissals/{row['id']}/adjudicate",
        json={"status": "confirmed_fp", "note": "checked upstream"},
        headers={"X-Admin-Key": "s3cret-admin-key", "X-Actor": "bob"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["dismissal"]["adjudication_status"] == "confirmed_fp"
    assert body["dismissal"]["adjudicator"] == "bob"
    assert body["calibration"]["applied"] == 1


@pytest.mark.asyncio
async def test_adjudication_rejects_a_status_that_is_not_a_verdict(api):
    row = await _dismissed(api)
    resp = await api.post(
        f"/api/admin/dismissals/{row['id']}/adjudicate",
        json={"status": "pending"},
        headers={"X-Admin-Key": "s3cret-admin-key"},
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_the_scan_dismissal_list_is_readable(api):
    await _dismissed(api)
    resp = await api.get("/api/scans/1/dismissals")
    assert resp.status_code == 200
    rows = resp.json()["dismissals"]
    assert len(rows) == 1
    assert rows[0]["fingerprint"] == "fp-abc"


@pytest.mark.asyncio
async def test_the_admin_list_filters_by_status(api):
    await _dismissed(api)
    resp = await api.get(
        "/api/admin/dismissals?status=pending",
        headers={"X-Admin-Key": "s3cret-admin-key"},
    )
    assert resp.status_code == 200
    assert len(resp.json()["dismissals"]) == 1

    empty = await api.get(
        "/api/admin/dismissals?status=confirmed_fp",
        headers={"X-Admin-Key": "s3cret-admin-key"},
    )
    assert empty.json()["dismissals"] == []


@pytest.mark.asyncio
async def test_reading_an_unknown_dismissal_is_a_404(api):
    resp = await api.get(
        "/api/admin/dismissals/999", headers={"X-Admin-Key": "s3cret-admin-key"}
    )
    assert resp.status_code == 404

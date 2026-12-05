"""Dismissal endpoints (Wave 3C).

Two rungs, deliberately different in who may act:

* ``POST /api/scans/{scan_id}/findings/{fingerprint}/dismiss`` — the reporter's
  credential (the normal scan API key, or open in dev). Writes a `pending` row. It does
  **not** change any number anywhere.
* ``POST /api/admin/dismissals/{id}/adjudicate`` — the adjudicator's credential. Only
  `confirmed_fp` feeds calibration, and only here.

The split is the anti-gaming rule expressed as an API shape: a scanner that marks its
own output correct would be worthless, and a user who can dismiss their way to a
disabled gate would be worse.
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.api_security import require_adjudicator, require_api_key
from app.dismissals import (
    ADJUDICATION_VERDICTS,
    DismissalFact,
    recalibrate,
    validate_reason,
)
from app.store import (
    adjudicate_dismissal,
    create_dismissal,
    dismissal_facts,
    get_dismissal,
    get_scan,
    list_dismissals,
    record_breaker_events,
)

router = APIRouter(prefix="/api", tags=["dismissals"])


class DismissRequest(BaseModel):
    reason_code: str = Field(..., description="one of the eight accepted reason codes")
    note: Optional[str] = Field(default=None, max_length=2000)
    actor: str = Field(default="anonymous", max_length=120)


class AdjudicateRequest(BaseModel):
    status: str = Field(..., description="confirmed_fp or rejected")
    note: Optional[str] = Field(default=None, max_length=2000)


def _finding_for(scan: dict, fingerprint: str) -> Optional[dict]:
    """The stored finding the fingerprint names, or None.

    A dismissal of a fingerprint that is not in this scan is refused: accepting it
    would create a row that no finding explains, and an adjudicator could then move a
    ledger sample that never existed.
    """
    for finding in scan.get("findings") or []:
        if isinstance(finding, dict) and finding.get("fingerprint") == fingerprint:
            return finding
    return None


@router.post("/scans/{scan_id}/findings/{fingerprint}/dismiss")
async def dismiss_finding(
    scan_id: int,
    fingerprint: str,
    body: DismissRequest,
    _: None = Depends(require_api_key),
) -> dict:
    scan = await get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"scan {scan_id} not found")
    finding = _finding_for(scan, fingerprint)
    if finding is None:
        raise HTTPException(
            status_code=404,
            detail=f"no finding with fingerprint {fingerprint} in scan {scan_id}",
        )
    try:
        reason = validate_reason(body.reason_code)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    row = await create_dismissal(
        scan_id,
        fingerprint,
        reason,
        actor=body.actor,
        note=body.note,
        rule_id=finding.get("rule_id"),
        input_class=finding.get("input_class") or "",
    )
    return {
        "dismissal": row,
        # Said out loud so a caller cannot believe the click changed the gate.
        "adjudication_required": True,
        "note": "recorded; calibration moves only after an adjudicator confirms",
    }


@router.get("/scans/{scan_id}/dismissals")
async def list_scan_dismissals(
    scan_id: int,
    _: None = Depends(require_api_key),
) -> dict:
    return {"dismissals": await list_dismissals(scan_id=scan_id)}


@router.post("/admin/dismissals/{dismissal_id}/adjudicate")
async def adjudicate(
    dismissal_id: int,
    body: AdjudicateRequest,
    adjudicator: str = Depends(require_adjudicator),
) -> dict:
    if body.status not in ADJUDICATION_VERDICTS:
        raise HTTPException(
            status_code=422,
            detail=(
                f"status must be one of {sorted(ADJUDICATION_VERDICTS)}, "
                f"got {body.status!r}"
            ),
        )
    try:
        row = await adjudicate_dismissal(
            dismissal_id, body.status, adjudicator=adjudicator, note=body.note
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if row is None:
        raise HTTPException(
            status_code=404, detail=f"dismissal {dismissal_id} not found"
        )

    # Recompute the ledger from the CURRENT rows and audit any stratum that lost its
    # licence to block. A raw dismissal cannot reach this code path.
    facts = [
        DismissalFact(
            status=item["status"],
            rule_id=item["rule_id"],
            input_class=item["input_class"],
            fingerprint=item.get("fingerprint", ""),
        )
        for item in await dismissal_facts()
    ]
    from app.calibration import (
        CalibrationLedger,
        default_metrics_path,
        load_baseline_metrics,
    )

    ledger = load_baseline_metrics(default_metrics_path())  # empty when absent
    if not isinstance(ledger, CalibrationLedger):
        ledger = CalibrationLedger()
    result = recalibrate(ledger, facts)
    await record_breaker_events(result.breaker_events)
    return {
        "dismissal": row,
        "calibration": {
            "applied": result.applied,
            "unattributed": result.unattributed,
            "blocking_disabled": [event.to_detail() for event in result.breaker_events],
        },
    }


@router.get("/admin/dismissals/{dismissal_id}")
async def read_dismissal(
    dismissal_id: int,
    _: str = Depends(require_adjudicator),
) -> dict:
    row = await get_dismissal(dismissal_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"dismissal {dismissal_id} not found")
    return {"dismissal": row}


@router.get("/admin/dismissals")
async def list_admin_dismissals(
    status: Optional[str] = Query(default=None),
    _: str = Depends(require_adjudicator),
) -> dict:
    return {"dismissals": await list_dismissals(status=status)}

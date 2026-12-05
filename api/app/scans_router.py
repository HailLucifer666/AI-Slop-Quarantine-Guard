"""Whole-repo scan API (Stage 2).

Three ways to start a scan, all returning ``202 {scan_id}`` and processed async by
the worker:
- ``POST /api/scans`` JSON ``{"source": "url", "url": ...}``  — clone a public repo.
- ``POST /api/scans`` JSON ``{"source": "local", "path": ...}`` — a local dir (dev only).
- ``POST /api/scans`` multipart with a ``file`` field            — upload a zip.

Reads:
- ``GET /api/scans``        — recent scans (summary) for the dashboard list.
- ``GET /api/scans/{id}``   — full detail incl. findings + analytics.

The endpoint validates input at the boundary (URL host, dev-gate, size) so we never
enqueue a job that can't run. The clone/extract re-validates defensively in ``ingest``.
"""

import asyncio
import json
import os
import re
import tempfile
import time
from typing import Optional
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse

from app.api_security import rate_limit, require_scan_auth, require_tenant
from app.config import settings
from app.ingest import IngestError, upload_directory, validate_clone_url
from app.queue import enqueue_scan
from app.store import count_scans, create_scan, fail_scan, get_scan, list_scans, summarize_scans

# SSE poll interval + a hard ceiling on stream lifetime — a scan stuck "running"
# (a known worker-reliability gap, see Phase 4) must not hold a connection open
# forever; the client falls back to its own poll once the stream ends.
_SSE_POLL_SECONDS = 1.0
_SSE_MAX_SECONDS = 15 * 60

router = APIRouter(prefix="/api/scans", tags=["scans"])

# Cap the raw upload before buffering it (compressed bytes). The unpacked-size caps
# live in ingest.read_zip; this just stops an oversized request body up front.
MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MB

# The declared Content-Length counts the whole multipart envelope, not just the file:
# boundary lines and part headers ride along. Comparing that number against a
# file-size limit would reject a file just under the cap while reporting "uploaded
# file too large", so the envelope gets its own allowance.
MULTIPART_ENVELOPE_SLACK_BYTES = 1024 * 1024  # 1 MiB


@router.post("", status_code=202, dependencies=[Depends(rate_limit)])
async def start_scan(request: Request, tenant=Depends(require_scan_auth)):
    """Create a scan and enqueue it. Branches on content-type: multipart = zip upload."""
    content_type = request.headers.get("content-type", "")

    if content_type.startswith("multipart/form-data"):
        return await _start_zip_scan(request, tenant)

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="expected a JSON body or a multipart upload")
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="JSON body must be an object")

    source = body.get("source")
    if source == "url":
        return await _start_url_scan(body, tenant)
    if source == "local":
        return await _start_local_scan(body, tenant)
    raise HTTPException(
        status_code=400,
        detail="source must be 'url' or 'local' (zip is sent as a multipart upload)",
    )


def _tenant_id(tenant) -> Optional[int]:
    """The tenant id from the dependency, or None in single-install mode."""
    return tenant["tenant_id"] if isinstance(tenant, dict) else None


async def _enqueue_or_fail(
    scan_id: int, source: str, ref: str, tenant_id: Optional[int] = None
) -> None:
    """Enqueue a created scan, or mark it failed so it can't linger as a phantom.

    The row must be committed first — ``enqueue_scan`` needs the DB-assigned id — so a
    Redis outage would otherwise leave a row at "queued" that no worker will ever see
    and nothing will ever fail. That phantom then sits at the top of the scans list
    while the dashboard keeps showing the last *completed* scan as the current result.

    ``tenant_id`` is threaded into ``fail_scan`` because on PostgreSQL half of that
    promise is otherwise dead: without the GUC the fail-closed policy hides the row, the
    update is dropped, and this endpoint still answers 503 "the scan was recorded as
    failed" — a lie about what it just did.
    """
    try:
        await enqueue_scan(scan_id, source, ref)
    except Exception as exc:  # noqa: BLE001 — any queue failure, not just Redis errors
        await fail_scan(
            scan_id, f"could not be queued for scanning: {exc}", tenant_id=tenant_id
        )
        raise HTTPException(
            status_code=503,
            detail="scan queue is unavailable; the scan was recorded as failed, please retry",
        ) from exc


async def _start_url_scan(body: dict, tenant=None) -> dict:
    url = (body.get("url") or "").strip()
    if not url:
        raise HTTPException(status_code=400, detail="url is required for source=url")
    try:
        validate_clone_url(url)  # https + allowed forge host (SSRF guard)
    except IngestError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    scan_id = await create_scan("url", url, _tenant_id(tenant))
    await _enqueue_or_fail(scan_id, "url", url, _tenant_id(tenant))
    return {"scan_id": scan_id}


async def _start_local_scan(body: dict, tenant=None) -> dict:
    if settings.environment != "development":
        raise HTTPException(status_code=403, detail="local-folder scans are only allowed in development")
    path = (body.get("path") or "").strip()
    if not path or not os.path.isdir(path):
        raise HTTPException(status_code=400, detail="path must be an existing directory")
    scan_id = await create_scan("local", path, _tenant_id(tenant))
    await _enqueue_or_fail(scan_id, "local", path, _tenant_id(tenant))
    return {"scan_id": scan_id}


def _capped_receive(receive, cap: int):
    """Wrap an ASGI ``receive`` so the cap binds *during* multipart parsing.

    A Content-Length pre-check cannot see a chunked upload, which sends no length at
    all. And counting the file afterwards is a post-mortem: request.form() pulls the
    entire body through receive() first, spooling a file part to disk with no ceiling
    of its own (measured 2026-11-30: a 4.2 KB body against a 64-byte cap was consumed
    in full before the streaming count raised). Enforcing at the transport is the only
    place that stops the allocation instead of reporting it.
    """
    total = 0

    async def wrapped():
        nonlocal total
        message = await receive()
        if message.get("type") == "http.request":
            total += len(message.get("body", b""))
            if total > cap:
                raise HTTPException(status_code=413, detail="uploaded file too large")
        return message

    return wrapped


async def _start_zip_scan(request: Request, tenant=None) -> dict:
    # Cheap rejection first: a declared length over the cap never needs a byte read.
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > MAX_UPLOAD_BYTES + MULTIPART_ENVELOPE_SLACK_BYTES:
                raise HTTPException(status_code=413, detail="uploaded file too large")
        except ValueError:
            pass

    # The enforcement, for everything the declared length cannot cover (chunked
    # bodies, or a body that lies about its length).
    capped = Request(
        request.scope,
        _capped_receive(request.receive, MAX_UPLOAD_BYTES + MULTIPART_ENVELOPE_SLACK_BYTES),
    )
    form = await capped.form()
    upload = form.get("file")
    if upload is None or not hasattr(upload, "read"):
        raise HTTPException(status_code=400, detail="multipart upload requires a 'file' field")

    # Stream straight to the shared spool instead of building a second in-memory copy
    # of the archive. The worker reads this exact path and is confined to this dir.
    fd, tmp_path = tempfile.mkstemp(
        prefix="slopupload-", suffix=".zip", dir=upload_directory()
    )
    total_bytes = 0
    try:
        with os.fdopen(fd, "wb") as fh:
            while True:
                chunk = await upload.read(65536)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_UPLOAD_BYTES:
                    raise HTTPException(status_code=413, detail="uploaded file too large")
                fh.write(chunk)
        if total_bytes == 0:
            raise HTTPException(status_code=400, detail="uploaded file is empty")

        filename = getattr(upload, "filename", None) or "upload.zip"
        scan_id = await create_scan("zip", filename, _tenant_id(tenant))
        # Marks the row failed on a queue outage, so it can't linger as a phantom.
        await _enqueue_or_fail(scan_id, "zip", tmp_path, _tenant_id(tenant))
    except Exception:
        # Don't leak the spooled upload if the read, DB insert or Redis enqueue fails.
        os.unlink(tmp_path)
        raise
    return {"scan_id": scan_id}


@router.get("", dependencies=[Depends(rate_limit)])
async def get_scans(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    tenant=Depends(require_tenant),
):
    """Recent scans (summary) for the dashboard list, paginated.

    Reads authenticate exactly like writes but do NOT share the scan quota: a tenant who
    has spent today's scans must still be able to look at the ones it already has. The
    list, the total and the has_more flag are scoped together — a scoped list beside an
    unscoped total would disclose another tenant's volume and report a page that never
    arrives.
    """
    tenant_id = _tenant_id(tenant)
    scans = await list_scans(limit=limit, offset=offset, tenant_id=tenant_id)
    total = await count_scans(tenant_id=tenant_id)
    return {"scans": scans, "total": total, "has_more": offset + len(scans) < total}


_RANGE_RE = re.compile(r"^(\d+)d$")


@router.get("/summary", dependencies=[Depends(rate_limit)])
async def get_scans_summary(range: str = Query("30d"), tenant=Depends(require_tenant)):
    """Cross-scan rollup (clean-pass-rate, totals, by-rule, top-files) for the
    dashboard overview. ``range`` is a window like '7d'/'30d'/'90d'."""
    match = _RANGE_RE.match(range)
    if not match:
        raise HTTPException(status_code=400, detail="range must look like '30d'")
    since = datetime.utcnow() - timedelta(days=int(match.group(1)))
    return await summarize_scans(since=since, tenant_id=_tenant_id(tenant))


@router.get("/{scan_id}", dependencies=[Depends(rate_limit)])
async def get_scan_detail(scan_id: int, tenant=Depends(require_tenant)):
    """Full scan detail incl. findings + analytics."""
    scan = await get_scan(scan_id, tenant_id=_tenant_id(tenant))
    if scan is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return scan


async def _scan_event_stream(scan_id: int, tenant_id: Optional[int] = None):
    """Poll the scan row and yield an SSE frame each time status/progress changes.
    Ends the stream on a terminal status, a missing scan, or the lifetime cap —
    never silently: a timed-out stream tells the client to fall back to polling."""
    last_payload = None
    deadline = time.monotonic() + _SSE_MAX_SECONDS
    while True:
        scan = await get_scan(scan_id, tenant_id=tenant_id)
        if scan is None:
            yield f"event: error\ndata: {json.dumps({'detail': 'scan not found'})}\n\n"
            return
        payload = {
            "status": scan["status"],
            "progress": scan["progress"],
            # Queue context rides along so an SSE subscriber sees "you are N in line".
            # Shape note: this frame ALWAYS carries the key (null when not queued),
            # while store.get_scan omits it entirely for non-queued rows — deliberate;
            # subscribers should treat null and missing alike.
            "queue_position": scan.get("queue_position"),
        }
        if payload != last_payload:
            yield f"data: {json.dumps(payload)}\n\n"
            last_payload = payload
        if scan["status"] in ("completed", "failed"):
            return
        if time.monotonic() >= deadline:
            yield f"event: timeout\ndata: {json.dumps({'detail': 'stream lifetime exceeded, keep polling'})}\n\n"
            return
        await asyncio.sleep(_SSE_POLL_SECONDS)


@router.get("/{scan_id}/events", dependencies=[Depends(rate_limit)])
async def stream_scan_events(scan_id: int, tenant=Depends(require_tenant)):
    """Live progress via Server-Sent Events while a scan runs — a smoother
    alternative to the dashboard's 2s poll. One-way (SSE, not a WebSocket) is
    enough since only the server ever has new information here."""
    tenant_id = _tenant_id(tenant)
    scan = await get_scan(scan_id, tenant_id=tenant_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return StreamingResponse(
        _scan_event_stream(scan_id, tenant_id=tenant_id), media_type="text/event-stream"
    )

"""FastAPI application entry point.

Handles GitHub webhook ingestion: POST /webhooks/github (HMAC verify → dedupe → enqueue → 202)
Health check: GET /healthz
"""

import asyncio
import json
import logging
from contextlib import asynccontextmanager

import redis
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import assert_server_entrypoint, settings
from app.db.session import init_db
from app.health_router import router as health_router
from app.queue import already_seen, enqueue_webhook_delivery, ping_redis, release_delivery
from app.redaction import configure_redacting_logging
from app.scans_router import router as scans_router
from app.crew_router import router as crew_router
from app.audit_router import router as audit_router
from app.dismissals_router import router as dismissals_router
from app.tenants_router import router as tenants_router
from app.settings_router import router as settings_router
from app.security import verify_github_signature
from app.store import reconcile_stale_scans

# uvicorn configures only its own loggers, so without this the root level stays at
# WARNING and every logger.info in the app is discarded — including which database
# resolved, the one line that makes an API/worker split diagnosable. The shared
# redacting formatter also scrubs exception text and credential-bearing URLs.
configure_redacting_logging()

logger = logging.getLogger(__name__)

# The CLI marker skips server-secret requirements; a server that inherited it must
# not start. Failing here is the difference between a refused deploy and an open API.
assert_server_entrypoint("the API")

# The cap exists so an unauthenticated request cannot make the API buffer a multi-GB
# body before the signature check even runs. It is set to GitHub's own documented
# ceiling ("Payloads are capped at 25 MB", docs.github.com webhook events), so no
# legitimate delivery is ever refused: a tighter number would buy nothing — the
# buffer is bounded either way — while turning a real event into a failed delivery.
# 1 MiB of headroom covers any framing difference in the transport.
MAX_WEBHOOK_BYTES = 26 * 1024 * 1024


async def _read_body_capped(request: Request, cap: int) -> bytes:
    """Read a request body without ever holding more than `cap` bytes.

    Content-Length is checked first (the cheap rejection); the streaming count is the
    enforcement for chunked bodies, where no Content-Length is sent at all.
    """
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > cap:
                raise HTTPException(status_code=413, detail="request body too large")
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > cap:
            raise HTTPException(status_code=413, detail="request body too large")
        chunks.append(chunk)
    return b"".join(chunks)

# How often the API re-checks for scans whose worker died. The worker runs the same
# reconciler at startup, but only the API can unwedge the dashboard when the worker
# never comes back at all — which is the case that actually stranded users.
RECONCILE_POLL_SECONDS = 60


async def _reconcile_loop() -> None:
    """Fail scans with a lapsed worker lease, forever, without ever raising."""
    while True:
        await asyncio.sleep(RECONCILE_POLL_SECONDS)
        try:
            await reconcile_stale_scans()
        except Exception:  # noqa: BLE001 — a bad pass must not end the loop
            logger.exception("stale-scan reconciliation pass failed")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Create tables on startup so the scan API + worker have somewhere to write."""
    await init_db()
    # Tenant mode claims an isolation guarantee; check the claim before serving, and
    # refuse to start on an unwired read path (see tenants.verify_tenant_wiring).
    from app.tenants import verify_rls_posture, verify_tenant_wiring

    warning = verify_tenant_wiring()
    if warning:
        logger.warning("hosted-mode warning: %s", warning)
    # The dialect is not the guarantee. Ask the catalog whether the policies are actually
    # enforced, and say so loudly when the deployment claims isolation it does not have —
    # or when 0003's forced RLS is on while TENANT_MODE is off, which makes a
    # single-install PostgreSQL unable to read or write scans at all.
    posture_warning = await verify_rls_posture()
    if posture_warning:
        logger.warning("rls posture: %s", posture_warning)
    # Clear anything already stranded by a past worker crash before serving traffic,
    # so the dashboard doesn't open on a stuck "running" scan.
    try:
        await reconcile_stale_scans()
    except Exception:  # noqa: BLE001 — never block startup on a reconciliation pass
        logger.exception("startup stale-scan reconciliation failed")
    reconciler = asyncio.create_task(_reconcile_loop())
    try:
        yield
    finally:
        reconciler.cancel()


_is_dev = settings.environment == "development"
app = FastAPI(
    title="AI Slop Quarantine Guard",
    lifespan=lifespan,
    docs_url="/docs" if _is_dev else None,
    redoc_url="/redoc" if _is_dev else None,
    openapi_url="/openapi.json" if _is_dev else None,
)

# The Next.js dashboard calls these endpoints from the browser.
_origins = [o.strip() for o in settings.cors_origins.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_methods=["*"],
    allow_headers=["*"],
)

from app.observability import init_tracing  # noqa: E402 — startup wiring, one call

if init_tracing():
    import logging as _logging
    _logging.getLogger("main").info("OpenTelemetry tracing enabled")
else:
    import logging as _logging
    _logging.getLogger("main").info(
        "OpenTelemetry SDK not installed; tracing is off (this is stated, not hidden)"
    )

app.include_router(scans_router)
app.include_router(crew_router)
app.include_router(audit_router)
app.include_router(dismissals_router)
app.include_router(tenants_router)
app.include_router(settings_router)
app.include_router(health_router)


@app.get("/healthz")
async def healthz():
    """Health check endpoint. redis=false means the worker is retrying in the
    background — not that the API is broken (Redis is a soft dependency)."""
    return {"status": "ok", "redis": await ping_redis()}


@app.post("/webhooks/github")
async def github_webhook(request: Request):
    """GitHub webhook handler.

    HMAC-SHA256 verify (raw body) → dedupe by X-GitHub-Delivery → enqueue → 202.
    No analysis happens here — that's the worker's job (Phase 2). The point is
    to ACK in well under 10s so GitHub never times out and retries.
    """
    raw_body = await _read_body_capped(request, MAX_WEBHOOK_BYTES)
    signature = request.headers.get("X-Hub-Signature-256", "")
    delivery_guid = request.headers.get("X-GitHub-Delivery", "")
    event = request.headers.get("X-GitHub-Event", "")

    # 1. Verify HMAC on the RAW bytes, before parsing anything.
    try:
        valid = verify_github_signature(raw_body, signature, settings.github_webhook_secret)
    except ValueError:
        raise HTTPException(status_code=401, detail="malformed signature header")
    if not valid:
        raise HTTPException(status_code=401, detail="signature verification failed")

    if not delivery_guid:
        raise HTTPException(status_code=400, detail="missing X-GitHub-Delivery header")

    # 2. Parse before claiming the GUID — a body we cannot read was never a delivery
    #    we handled, and must not consume the dedupe key.
    try:
        payload = json.loads(raw_body)
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="malformed JSON body")

    # Validate the SHAPE here, on the side that can still answer with a status code.
    # json.loads accepts any JSON value, so `"x"` or `42` used to be enqueued and then
    # crash the worker on payload.get(...) - one delivery, one dead consumer.
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="webhook body must be a JSON object")

    # 3/4. Idempotency + enqueue. Two failure classes, two honest answers:
    #   - Redis is down → 503, GitHub retries later, the worker backs off and
    #     drains the queue once Redis returns (never a 500 traceback).
    #   - any other enqueue failure → release the dedupe claim so the delivery is
    #     retried instead of silently swallowed (the job exists nowhere).
    try:
        if await already_seen(delivery_guid):
            logger.info("duplicate delivery ignored: %s", delivery_guid)
            return JSONResponse({"status": "duplicate"}, status_code=200)
        await enqueue_webhook_delivery(delivery_guid, event, payload)
    except (redis.exceptions.ConnectionError, redis.exceptions.TimeoutError, OSError):
        # A claim may have been SET before the enqueue LPUSH failed. Never leave it
        # behind: GitHub's retry would then be answered "duplicate" and the PR would
        # never be analyzed. The release itself may also fail while Redis is down;
        # that is logged by the helper and cannot be improved here.
        await release_delivery(delivery_guid)
        raise HTTPException(
            status_code=503,
            detail="Webhook processing unavailable (Redis not reachable).",
        )
    except Exception:
        await release_delivery(delivery_guid)
        raise
    logger.info("enqueued delivery=%s event=%s", delivery_guid, event)

    return JSONResponse({"status": "accepted"}, status_code=202)

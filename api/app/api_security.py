"""Scan-API protection (Sprint A): API-key auth + per-IP rate limiting.

Both are FastAPI dependencies reusing the existing Redis. They close the
"anyone can trigger unlimited repo clones via POST /api/scans" hole.

* ``require_api_key`` — if ``settings.api_key`` is set, require a matching
  ``X-API-Key`` header (constant-time compare). Empty key = open mode so the
  local dashboard works out of the box (mirrors the demo-mode AuthGate).
* ``rate_limit`` — a fixed-window per-minute counter keyed by client IP, applied
  even in open mode so an unauthenticated instance still can't be abused.
  Fail-open: if Redis is down we allow the request (availability over a hard
  lockout — the same fail-safe stance the analyzers take).
"""

import hmac
import time

from fastapi import Header, HTTPException, Request
from typing import Optional

from app.config import settings
from app.queue import get_redis


async def require_api_key(x_api_key: str = Header(default="")) -> None:
    """Reject the request unless a configured API key matches (open if unset)."""
    expected = settings.api_key
    if not expected:
        return  # no key configured → open mode (dev / demo)
    if not hmac.compare_digest(x_api_key, expected):
        raise HTTPException(status_code=401, detail="invalid or missing API key")


# Forwarded-client headers, most specific first. Trusted ONLY because the platform
# proxy is the sole ingress and overwrites them on every inbound request — never trust
# these when the app is reachable directly, since a client can set any header it likes.
_CLIENT_IP_HEADERS = ("fly-client-ip", "cf-connecting-ip", "x-real-ip")


def _client_ip(request: Request) -> str:
    """The end client's address, not the proxy's.

    ``request.client.host`` is the peer of the TCP connection. Behind fly.io that is the
    proxy for EVERY caller, so a "per-IP" window silently became one global bucket: all
    users shared a single 60/min allowance and any one caller could exhaust it for
    everybody. Falls back to the peer address when no forwarded header is present, which
    is the correct answer for a direct local connection.
    """
    for header in _CLIENT_IP_HEADERS:
        value = request.headers.get(header, "").strip()
        if value:
            # x-real-ip is single-valued, but be tolerant of a comma list.
            return value.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


async def rate_limit(request: Request) -> None:
    """Per-IP per-minute rate limit, split into separate read (GET) and write buckets.

    Read-only dashboard polling (GET /api/scans/{id}, /api/scans, /api/settings) gets 5x
    the write allowance so live polling can never lock out the dashboard or starve scan
    creation, while write endpoints (POST /api/scans, POST /api/crew/explain) stay capped
    at ``settings.rate_limit_per_minute``. <=0 disables; Redis error fails open.
    """
    base_limit = settings.rate_limit_per_minute
    if base_limit <= 0:
        return
    is_read = request.method in ("GET", "HEAD", "OPTIONS")
    bucket = "r" if is_read else "w"
    limit = base_limit * 5 if (is_read and base_limit >= 10) else base_limit
    window = int(time.time() // 60)
    key = f"sqg:rl:{bucket}:{_client_ip(request)}:{window}"
    try:
        redis = get_redis()
        count = await redis.incr(key)
        if count == 1:
            await redis.expire(key, 60)
        over_limit = count > limit
    except Exception:  # noqa: BLE001 — Redis down → don't lock users out
        return
    # Inside the same try/except as the counter: reading `count` after the handler meant
    # an expire() failure skipped the check entirely for that request.
    if over_limit:
        raise HTTPException(status_code=429, detail="rate limit exceeded; try again shortly")


async def require_adjudicator(
    x_admin_key: str = Header(default=""),
    x_actor: str = Header(default=""),
) -> str:
    """The adjudication role, expressed as a credential — and refusing when unset.

    Wave 4 brings real identity (tenants, users, sessions). Until then a role has to be
    carried by *something the caller cannot forge*, and a header is only trustworthy if
    it is compared against a secret we hold. So the admin key IS the security-admin
    role, in a header of its own — the scan API key is a different credential with a
    different blast radius.

    Unset key → 503, never open. An unconfigured role gate that silently allows
    everyone is the same defect as a denylist that matches nothing.
    """
    expected = settings.admin_api_key
    if not expected:
        raise HTTPException(
            status_code=503,
            detail="adjudication is not configured (ADMIN_API_KEY is unset)",
        )
    if not hmac.compare_digest(x_admin_key, expected):
        raise HTTPException(
            status_code=403, detail="adjudication requires the admin credential"
        )
    return (x_actor.strip() or "admin")[:120]


async def _tenant_from_key(raw: str) -> dict:
    """Resolve a raw tenant key to its tenant, or 401. Commits no quota check.

    `app.store.async_session` is the one place tests replace; importing it at CALL time
    (not module import) is what makes the dependency testable against a temp DB.
    """
    from app.store import async_session
    from app.tenants import resolve_api_key

    async with async_session() as session:
        tenant = await resolve_api_key(session, raw)
    if tenant is None:
        raise HTTPException(
            status_code=401,
            detail="a valid tenant API key is required (X-API-Key)",
        )
    return tenant


async def require_tenant(x_api_key: str = Header(default="")) -> Optional[dict]:
    """The calling tenant, for READS. Authentication only — no quota.

    Reads and writes share a credential but not a budget. Gating a read on the scan
    quota means a tenant who has spent today's scans cannot look at the scans they
    already have, which is the opposite of what a quota is for: the quota bounds WORK,
    not visibility. (Found while wiring the read endpoints to tenant auth, 2026-12-04 —
    they had been pointed at `require_scan_auth`, which enforces both.)
    """
    if not settings.tenant_mode:
        # Single-install mode keeps the old gate EXACTLY: the configured API key still
        # protects reads. Returning None here without this call would have re-opened the
        # dashboard the moment tenancy was off (caught by
        # tests/test_scans_api.py::test_reads_require_api_key_when_configured).
        await require_api_key(x_api_key)
        return None
    return await _tenant_from_key(x_api_key)


async def tenant_context(x_api_key: str = Header(default="")) -> Optional[dict]:
    """Resolve the calling tenant and enforce its daily scan quota.

    Returns None in single-install mode, which is what the scan endpoints pass through
    as "no tenant". In tenant mode the key is mandatory: 401 for unknown/revoked,
    429 for a quota that is already spent. Refusing BEFORE the scan is enqueued is the
    point — a scan rejected after the fact would still have cloned a repository.

    KNOWN BOUND: the count and the insert are separate transactions, so N concurrent
    requests can pass a quota with one slot left. The overrun is bounded by concurrency;
    closing it needs an atomic counter (Redis INCR) as the authoritative gate, which is
    deferred with the rest of the hosted-mode work.
    """
    if not settings.tenant_mode:
        return None
    tenant = await _tenant_from_key(x_api_key)

    from app.store import async_session
    from app.tenants import evaluate_quota, rolling_day, used_scans_since

    async with async_session() as session:
        used = await used_scans_since(session, tenant["tenant_id"], rolling_day())
    decision = evaluate_quota(used, tenant["quota"])
    if not decision.allowed:
        raise HTTPException(
            status_code=429,
            detail=(
                f"daily scan quota exhausted for this tenant "
                f"({decision.used}/{decision.limit})"
            ),
        )
    return tenant


async def require_scan_auth(x_api_key: str = Header(default="")) -> Optional[dict]:
    """Authorize scan creation: tenant key when tenancy is on, API key otherwise.

    The two credentials cannot be required together. `settings.api_key` is mandatory
    outside development, and a tenant key is a DIFFERENT secret, so requiring both on
    the same header would 401 every request (found in independent review, 2026-12-03).
    """
    if settings.tenant_mode:
        return await tenant_context(x_api_key=x_api_key)
    await require_api_key(x_api_key)
    return None

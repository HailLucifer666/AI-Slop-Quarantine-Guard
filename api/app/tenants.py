"""Tenant identity, API keys and quotas (Wave 4).

Three decisions this module exists to keep in one place:

1. **Keys are hashed, never stored.** `hash_api_key` is a plain SHA-256 of the raw
   token, so a database dump yields no working credential. SHA-256 is right here (unlike
   for passwords) because the input is a 32-byte random token, not a human-chosen
   secret: there is no dictionary to attack, and the hash is used as a lookup key.
2. **Roles are a closed set.** `member`, `maintainer`, `security_admin`. An unknown
   string is refused at creation time rather than becoming a privilege by typo.
3. **Quota is counted before the work, on the tenant's own clock.** A scan that would
   exceed the daily limit is refused with a named reason, not silently queued — the
   difference between "we will get to it" and "you are over your plan".

Redis keys are namespaced per tenant (`sqg:t<id>:...`) so two customers sharing one
Redis cannot collide on rate-limit windows or cached registry lookups.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy import func, select

TENANT_ROLES = frozenset({"member", "maintainer", "security_admin"})
# Roles that may adjudicate a dismissal. `security_admin` is the one Wave 3C's
# credential gate maps onto when real identity lands.
ADJUDICATOR_ROLES = frozenset({"maintainer", "security_admin"})

_KEY_BYTES = 32


def hash_api_key(raw: str) -> str:
    """SHA-256 hex of a raw token. The only form ever written to the database."""
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def generate_api_key() -> tuple[str, str]:
    """(raw, hash). The raw value is returned ONCE, at creation, and never stored."""
    raw = secrets.token_urlsafe(_KEY_BYTES)
    return raw, hash_api_key(raw)


def validate_role(role: str) -> str:
    if role not in TENANT_ROLES:
        raise ValueError(
            f"unknown role {role!r}; accepted: {', '.join(sorted(TENANT_ROLES))}"
        )
    return role


def redis_prefix(tenant_id: Optional[int]) -> str:
    """Per-tenant Redis namespace. None (open mode) keeps the legacy `sqg:` prefix."""
    return f"sqg:t{tenant_id}:" if tenant_id is not None else "sqg:"


@dataclass(frozen=True)
class QuotaDecision:
    """Allowed or refused, with the number that decided it."""

    allowed: bool
    used: int
    limit: int

    def to_dict(self) -> dict:
        return {"allowed": self.allowed, "used": self.used, "limit": self.limit}


def evaluate_quota(used: int, limit: int) -> QuotaDecision:
    """A limit <= 0 means unlimited, which is the explicit way to say "no plan cap"."""
    if limit <= 0:
        return QuotaDecision(allowed=True, used=used, limit=limit)
    return QuotaDecision(allowed=used < limit, used=used, limit=limit)


async def used_scans_since(session, tenant_id: int, since: datetime) -> int:
    """How many scans this tenant created since `since` — the quota numerator.

    The GUC is set FIRST. Without it, PostgreSQL's fail-closed policy filters every row,
    the count is 0, and `evaluate_quota` allows unlimited scans — a tenant on a 100/day
    plan could scan forever. The quota only bit on SQLite, the one deployment that does
    not claim the guarantee (independent review, 2026-12-04).
    """
    from app.db.models import Scan

    await set_session_tenant(session, tenant_id)
    statement = select(func.count(Scan.id)).where(
        Scan.tenant_id == tenant_id, Scan.created_at >= since
    )
    return int((await session.execute(statement)).scalar() or 0)


def rolling_day(now: Optional[datetime] = None) -> datetime:
    """The quota window start: 24 hours back, not midnight.

    A calendar-day reset creates a burst at 00:00 (a tenant can spend two days' quota
    in two minutes), and it needs a timezone decision this product has never made.
    """
    return (now or datetime.utcnow()) - timedelta(hours=24)


async def resolve_api_key(session, raw: str) -> Optional[dict]:
    """The tenant/role a raw key names, or None for unknown or revoked.

    Unknown and revoked are one answer on purpose: telling a caller "that key existed
    but was revoked" is a small oracle. The audit log knows the difference.
    """
    from app.db.models import ApiKey, Tenant

    if not raw:
        return None
    digest = hash_api_key(raw)
    row = (
        await session.execute(
            select(ApiKey).where(
                ApiKey.key_hash == digest, ApiKey.revoked_at.is_(None)
            )
        )
    ).scalars().first()
    if row is None:
        return None
    tenant = await session.get(Tenant, row.tenant_id)
    if tenant is None or not tenant.active:
        return None
    return {
        "tenant_id": tenant.id,
        "tenant_slug": tenant.slug,
        "role": row.role,
        "api_key_id": row.id,
        "quota": tenant.scan_quota_per_day,
    }


async def create_api_key(
    session, tenant_id: int, *, label: str = "", role: str = "member"
) -> tuple[str, dict]:
    """Create a key and return (raw, row). Commits the caller's transaction."""
    from app.db.models import ApiKey

    validate_role(role)
    raw, digest = generate_api_key()
    row = ApiKey(tenant_id=tenant_id, key_hash=digest, label=label[:120], role=role)
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return raw, {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "label": row.label,
        "role": row.role,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


async def revoke_api_key(session, key_id: int) -> bool:
    """Revoke one key. Returns False when it does not exist (or is already revoked)."""
    from app.db.models import ApiKey

    row = await session.get(ApiKey, key_id)
    if row is None or row.revoked_at is not None:
        return False
    row.revoked_at = datetime.utcnow()
    await session.commit()
    return True


async def create_tenant(
    session, slug: str, name: str, *, scan_quota_per_day: int = 100
) -> dict:
    """Create a tenant. Slugs are the stable human key, so they must be unique."""
    from app.db.models import Tenant

    if not slug or not slug.replace("-", "").isalnum():
        raise ValueError("slug must be alphanumeric with dashes")
    if scan_quota_per_day < 0:
        raise ValueError("scan_quota_per_day must be >= 0 (0 means unlimited)")
    existing = (
        await session.execute(select(Tenant).where(Tenant.slug == slug))
    ).scalars().first()
    if existing is not None:
        raise ValueError(f"tenant slug already exists: {slug}")
    row = Tenant(slug=slug, name=name, scan_quota_per_day=scan_quota_per_day)
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return {
        "id": row.id, "slug": row.slug, "name": row.name,
        "scan_quota_per_day": row.scan_quota_per_day, "active": bool(row.active),
    }


async def list_tenants(session) -> list[dict]:
    from app.db.models import Tenant

    rows = (await session.execute(select(Tenant).order_by(Tenant.id))).scalars().all()
    return [
        {
            "id": row.id, "slug": row.slug, "name": row.name,
            "scan_quota_per_day": row.scan_quota_per_day, "active": bool(row.active),
        }
        for row in rows
    ]


# Transaction-local: `set_config(..., true)` is scoped to the current transaction, so a
# pooled connection cannot leak one tenant's setting into the next request.
TENANT_SETTING_SQL = "SELECT set_config('app.tenant_id', :tid, true)"


async def set_session_tenant(session, tenant_id: Optional[int]) -> None:
    """Apply the tenant to the CURRENT PostgreSQL transaction. No-op on SQLite.

    PostgreSQL row-level security reads `current_setting('app.tenant_id')`; without this
    call a tenant-scoped query returns ZERO rows (the policy is fail-closed) and an
    insert fails the WITH CHECK. SQLite has no RLS, so the call is deliberately inert
    there rather than pretending.
    """
    from sqlalchemy import text

    if tenant_id is None:
        return
    bind = getattr(session, "bind", None)
    if getattr(getattr(bind, "dialect", None), "name", "") != "postgresql":
        return
    await session.execute(text(TENANT_SETTING_SQL), {"tid": str(int(tenant_id))})


# Every read path whose result a tenant must not see unfiltered. Kept as a module
# constant so the startup check below and its test name the same set.
TENANT_SCOPED_READS = ("get_scan", "list_scans", "count_scans", "summarize_scans")


def verify_tenant_wiring() -> Optional[str]:
    """Check the hosted wiring BEFORE serving, and return a warning when enforcement is partial.

    Two different failures, deliberately handled differently:

    * A read path that does not accept a tenant is a WIRING BUG: tenant mode would
      serve one customer another's scans, so this raises and the process refuses to
      start. Asserting it structurally is the honest alternative to documenting the
      expectation and hoping.
    * Tenancy over a non-PostgreSQL database is a PARTIAL guarantee: the SQL filter
      still applies, but row-level security is not there to catch a path somebody
      forgets later, so isolation rests entirely on every query being written
      correctly. That is a warning, loudly stated, not a refusal — a refusal would
      make the SQLite test suite unable to exercise tenant mode at all.
    """
    from app.config import settings

    if not settings.tenant_mode:
        return None

    import inspect

    from app import store

    missing = [
        name for name in TENANT_SCOPED_READS
        if "tenant_id" not in inspect.signature(getattr(store, name)).parameters
    ]
    if missing:
        raise RuntimeError(
            "TENANT_MODE is on but these read paths do not accept a tenant: "
            f"{', '.join(missing)}. They would serve one tenant another tenant's "
            "scans. Wire them before starting in tenant mode."
        )

    from app.db.session import engine

    dialect = getattr(getattr(engine, "dialect", None), "name", "unknown")
    if dialect != "postgresql":
        return (
            f"TENANT_MODE is on but the database dialect is {dialect!r}: row-level "
            "security is NOT enforced in the database. Isolation rests entirely on "
            "every query carrying its tenant predicate."
        )
    return None


async def verify_rls_posture() -> Optional[str]:
    """Ask the CATALOG whether isolation is enforced, and return a warning if not.

    `verify_tenant_wiring` answers a different question — "is this PostgreSQL?" — and a
    dialect check is not the same as a guarantee. Three cells it could not see
    (independent review, 2026-12-04):

    * a PostgreSQL database built by `init_db`/`create_all` rather than
      `alembic upgrade head` has no `tenant_isolation` policies, so the dialect check
      passes while isolation rests only on the SQL predicate;
    * a role with BYPASSRLS makes the policies inert;
    * the INVERSE deployment: 0003 forces RLS unconditionally, so PostgreSQL with
      TENANT_MODE off can neither insert a scan (WITH CHECK) nor read one. A
      single-install Postgres deployment is broken and was completely silent.

    Warning only: refusing here would block a fresh dev database that has not been
    migrated yet. The authority is `app.posture.rls_posture`, also at
    `/api/health/posture`.
    """
    from app.config import settings
    from app.db.session import engine

    if getattr(getattr(engine, "dialect", None), "name", "") != "postgresql":
        return None

    from app.posture import posture_summary

    summary = await posture_summary(engine)
    if not summary.get("supported"):
        return None
    enforced = bool(summary.get("all_isolated"))
    if enforced and not settings.tenant_mode:
        return (
            "row-level security is ENFORCED but TENANT_MODE is off: this deployment "
            "cannot insert or read scans (the policy is fail-closed). Either set "
            "TENANT_MODE with tenant keys, or run without the tenancy migrations."
        )
    if settings.tenant_mode and not enforced:
        tables = [
            entry.get("table") for entry in summary.get("tables", [])
            if not entry.get("isolated")
        ]
        return (
            "TENANT_MODE is on but row-level security is NOT enforced on: "
            f"{', '.join(str(t) for t in tables) or 'unknown tables'}. Isolation rests "
            "on every query carrying its tenant predicate."
        )
    return None


async def assert_worker_can_cross_tenants(session) -> None:
    """Refuse to run a tenant-mode worker whose role cannot see across tenants.

    The worker is the one component that is CROSS-tenant by construction: it picks up a
    job without knowing whose it is, then reads the scan row to learn the tenant.
    `scan_outbox.claim_due` scans every tenant's due rows for the same reason. Under
    `FORCE ROW LEVEL SECURITY` both read nothing, so `complete_scan` logs "result
    dropped" and every scan completes invisibly — a fail-closed but silent failure, and
    the worst kind to debug.

    So the requirement is stated and checked rather than assumed: the worker's database
    role must have BYPASSRLS (or the deployment must run one worker per tenant, which is
    a different design). A no-op unless tenancy is on over PostgreSQL.
    """
    from app.config import settings

    if not settings.tenant_mode:
        return

    from sqlalchemy import text

    from app.db.session import engine

    if getattr(getattr(engine, "dialect", None), "name", "") != "postgresql":
        return  # the non-Postgres warning already covers this deployment

    # A SUPERUSER bypasses row security too, and `rolbypassrls` is a separate attribute
    # that is FALSE for a superuser created by initdb. Checking only the attribute
    # refused a valid deployment and told the operator to grant something it did not
    # need (independent review, 2026-12-04).
    result = await session.execute(
        text("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user")
    )
    bypass = result.scalar()
    if bypass is not True:
        raise RuntimeError(
            "TENANT_MODE is on over PostgreSQL but the worker's database role is "
            f"neither superuser nor BYPASSRLS ({bypass!r}), so it cannot see across "
            "tenants. It would read no scan rows and complete nothing, silently. Grant "
            "the worker role BYPASSRLS (the API role does NOT need it) or run one "
            "worker per tenant."
        )

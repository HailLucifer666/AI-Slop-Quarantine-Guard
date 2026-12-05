# DATA_MODEL — the schema that ships

> **What runs today (`api/app/db/models.py` + `api/alembic/versions/`).**
>
> - **SQLite by default**, not Postgres. `DATABASE_URL` defaults to a file under `api/`.
>   PostgreSQL is supported and is the only dialect where row-level security exists.
> - **Alembic is the schema manager** (adopted 2026-12-03). `api/alembic/versions/` holds
>   `0001` (baseline), `0002` (`finding_dismissals`), `0003` (`tenants`, `api_keys`,
>   `scan_findings`, `scan_outbox`, `scans.tenant_id`, and PostgreSQL-only Force-RLS
>   policies) and `0004` (the ten legacy `scans` columns, inspector-guarded).
> - **`db/session.py::_ADDED_COLUMNS` is a compatibility path, not the schema manager.**
>   It adds those same ten columns at startup for databases created before Alembic (a
>   dev SQLite file never runs a migration). Every column in it now also appears in
>   revision `0004`; new schema goes in a numbered revision and nothing new is added to
>   the list.
> - **The `findings` and `analyses` tables below exist but are unused — 0 rows.** Whole-repo
>   scan results live as JSON text on the `scans` row (`findings_json`, `analytics_json`,
>   `coverage_json`, `groups_json`). Completed scans ALSO normalize each finding into
>   `scan_findings` — the JSON stays the transport the dashboard reads, the table is what
>   a query can join and count.
> - The real `scans` table also carries columns this document's older table sections do
>   not mention: `heartbeat_at` (worker liveness lease), `progress` (live phase),
>   `tenant_id`, and the provenance set `resolved_sha` / `content_hash` / `file_count` /
>   `ingested_at` / `engine_versions_json` / `suppressed_json`.
>
> Row-level security is PostgreSQL-only and fail-closed; `app.posture` reads the catalog
> and reports `supported: false` on SQLite rather than implying protection. The
> application must set the tenant per transaction (`app.tenants.set_session_tenant`), and
> every tenant-scoped READ and tenant-scoped INSERT does.
>
> **Two paths are deliberately NOT tenant-scoped, and both need a role that can see
> across tenants:** the worker (`complete_scan` reads a row to learn its tenant;
> `claim_due` scans every tenant's outbox) and the API's stale-scan reconciler. On
> PostgreSQL in tenant mode the worker REFUSES to start without `BYPASSRLS` or
> superuser. The API reconciler cannot see across tenants and currently logs nothing —
> so a scan whose worker died after startup stays "running" until the worker restarts.
> `app.posture.rls_posture` (also at `/api/health/posture`) is the authority on whether
> the policies are actually enforced; a dialect check is not the same question.
>
> **Known gap: `finding_dismissals` and `audit_log` carry no `tenant_id`.** Their routers
> authenticate with the single global API key, not a tenant key, so a tenant cannot reach
> them — but an operator holding that key can dismiss against, and read the audit trail
> of, any tenant's scan. Scoping them needs a migration and is not done.

> **The sections below are the ORIGINAL design draft** (PostgreSQL 14+, Supabase, the
> `installations`/`analyses`/`findings` shape). They are kept because they document the
> intent behind tables that still exist, and are marked where the shipped schema
> disagrees with them. The tenancy, outbox and dismissal tables — the ones that actually
> changed since — are documented at the end.

---

## Tables

### `installations`
GitHub App installations (one row per org/user).

```sql
CREATE TABLE installations (
    id BIGSERIAL PRIMARY KEY,
    github_installation_id BIGINT UNIQUE NOT NULL,
    github_account_id BIGINT NOT NULL,
    github_account_name VARCHAR(255) NOT NULL,
    github_account_type VARCHAR(50) NOT NULL,  -- 'User' | 'Organization'
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_installations_github_id ON installations(github_installation_id);
```

---

### `analyses`
One row per PR analysis (webhook trigger).

```sql
CREATE TABLE analyses (
    id BIGSERIAL PRIMARY KEY,
    installation_id BIGINT NOT NULL REFERENCES installations(id) ON DELETE CASCADE,
    
    -- PR context
    repo_owner VARCHAR(255) NOT NULL,
    repo_name VARCHAR(255) NOT NULL,
    repo_full_name VARCHAR(511) NOT NULL,  -- 'owner/repo'
    pr_number INTEGER NOT NULL,
    pr_title VARCHAR(1024),
    head_sha VARCHAR(40) NOT NULL,  -- commit SHA
    base_ref VARCHAR(255),
    head_ref VARCHAR(255),
    
    -- Deduplication & idempotency
    github_delivery_id VARCHAR(36) UNIQUE NOT NULL,  -- X-GitHub-Delivery header
    
    -- Status
    status VARCHAR(50) DEFAULT 'in_progress',  -- 'in_progress' | 'completed' | 'failed'
    trust_status VARCHAR(50) DEFAULT 'processing',  -- 'completed' | 'degraded' | 'failed' | 'skipped'
    check_run_id BIGINT,  -- GitHub Check Run ID (for updates)
    
    -- Timing
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    started_at TIMESTAMP,
    completed_at TIMESTAMP,
    duration_ms INTEGER,
    
    -- Cost tracking
    tokens_used INTEGER DEFAULT 0,
    cost_usd NUMERIC(7, 5) DEFAULT 0,
    
    -- Metadata
    metadata JSONB DEFAULT '{}',  -- flexible storage
    
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_analyses_installation ON analyses(installation_id);
CREATE INDEX idx_analyses_pr ON analyses(repo_full_name, pr_number);
CREATE INDEX idx_analyses_delivery ON analyses(github_delivery_id);
CREATE INDEX idx_analyses_created ON analyses(created_at DESC);
CREATE INDEX idx_analyses_status ON analyses(status);
```

---

### `findings`
Individual issues detected in an analysis (one row per finding).

```sql
CREATE TABLE findings (
    id BIGSERIAL PRIMARY KEY,
    analysis_id BIGINT NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    
    -- Finding identity
    rule_id VARCHAR(32) NOT NULL,  -- SQG001, SQG002, etc.
    tool VARCHAR(100) NOT NULL,    -- 'gitleaks', 'trivy', 'semgrep', etc.
    
    -- Severity & confidence
    confidence VARCHAR(50) NOT NULL,  -- 'CERTAIN' | 'HIGH' | 'MEDIUM'
    block_eligible BOOLEAN DEFAULT FALSE,
    
    -- Location in code
    file_path VARCHAR(1024) NOT NULL,
    line_start INTEGER,
    line_end INTEGER,
    
    -- Content
    message TEXT NOT NULL,
    evidence JSONB NOT NULL,  -- { snippet, context_before, context_after }
    fix_suggestion TEXT,
    
    -- Versions for reproducibility
    analyzer_version VARCHAR(20),
    rule_version VARCHAR(20),
    tool_version VARCHAR(20),
    diff_sha256 VARCHAR(64),
    evidence_sha256 VARCHAR(64),
    
    -- Metadata
    metadata JSONB DEFAULT '{}',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_findings_analysis ON findings(analysis_id);
CREATE INDEX idx_findings_rule ON findings(rule_id);
CREATE INDEX idx_findings_file ON findings(file_path);
CREATE INDEX idx_findings_confidence ON findings(confidence);
CREATE INDEX idx_findings_block ON findings(block_eligible);
```

---

### `webhook_deliveries`
Log of every webhook delivery (for debugging & deduplication).

```sql
CREATE TABLE webhook_deliveries (
    id BIGSERIAL PRIMARY KEY,
    github_delivery_id VARCHAR(36) UNIQUE NOT NULL,
    installation_id BIGINT NOT NULL REFERENCES installations(id) ON DELETE SET NULL,
    
    -- Webhook context
    event_type VARCHAR(100),  -- 'pull_request', 'check_run', etc.
    repo_full_name VARCHAR(511),
    
    -- Request details
    payload_size_bytes INTEGER,
    signature_valid BOOLEAN,
    
    -- Processing
    status VARCHAR(50) NOT NULL,  -- 'received' | 'queued' | 'processed' | 'failed'
    error_message TEXT,
    
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    processed_at TIMESTAMP
);

CREATE INDEX idx_webhook_delivery_id ON webhook_deliveries(github_delivery_id);
CREATE INDEX idx_webhook_installation ON webhook_deliveries(installation_id);
CREATE INDEX idx_webhook_created ON webhook_deliveries(created_at DESC);
```

---

### `audit_log`
Every significant action (for transparency & debugging).

```sql
CREATE TABLE audit_log (
    id BIGSERIAL PRIMARY KEY,
    installation_id BIGINT REFERENCES installations(id) ON DELETE SET NULL,
    
    -- Action details
    action VARCHAR(100) NOT NULL,  -- 'analysis_started', 'check_run_created', 'setting_changed', etc.
    actor VARCHAR(255),  -- 'system', 'user@github', 'webhook'
    
    -- Target
    resource_type VARCHAR(50),
    resource_id VARCHAR(255),
    
    -- Changes
    changes JSONB DEFAULT '{}',  -- { old_value, new_value }
    
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_audit_installation ON audit_log(installation_id);
CREATE INDEX idx_audit_action ON audit_log(action);
CREATE INDEX idx_audit_created ON audit_log(created_at DESC);
```

---

### `settings`
Per-repo configuration (dashboard-editable).

```sql
CREATE TABLE settings (
    id BIGSERIAL PRIMARY KEY,
    installation_id BIGINT NOT NULL REFERENCES installations(id) ON DELETE CASCADE,
    repo_full_name VARCHAR(511) NOT NULL,
    
    -- Blocking & confidence
    block_mode BOOLEAN DEFAULT FALSE,  -- Enable blocking? (Phase 9+)
    blocked_rules VARCHAR(255) DEFAULT 'SQG001,SQG002',  -- Comma-separated
    
    -- AI Crew (Phase 7+)
    ai_enabled BOOLEAN DEFAULT FALSE,
    ai_model VARCHAR(100) DEFAULT 'claude-haiku-4-5',
    
    -- Allowlists
    path_allowlist TEXT,  -- Newline-separated globs
    rule_allowlist TEXT,  -- Comma-separated SQG###
    
    -- Privacy
    retain_findings_days INTEGER DEFAULT 90,
    
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(installation_id, repo_full_name)
);

CREATE INDEX idx_settings_installation ON settings(installation_id);
CREATE INDEX idx_settings_repo ON settings(repo_full_name);
```

---

## Data Lifecycle

### Retention Policy

- **`findings`:** 90 days (default, configurable per repo).
- **`analyses`:** 180 days (for history).
- **`webhook_deliveries`:** 30 days (debug only).
- **`audit_log`:** 1 year (compliance).
- **`installations`:** indefinite (core identity).

Archive after retention window, then delete.

### Idempotency

`analyses` deduplicated by `github_delivery_id` (unique constraint). Webhook redelivery → same delivery ID → `INSERT ... ON CONFLICT DO UPDATE` (update check run status if already processed).

### Indexes

- All foreign keys indexed.
- Range queries: `created_at DESC` (recent first).
- Lookup: `installation_id`, `repo_full_name`, `rule_id`.
- Status/flag queries: `status`, `block_eligible`, `confidence`.

---

## Schema Diagram (Text)

```
┌─────────────┐
│installations│  (GitHub App installations)
└─────────────┘
      │
      ├─→ ┌──────────────────┐
      │   │analyses          │  (PR analyses, one per webhook)
      │   └──────────────────┘
      │         │
      │         ├─→ ┌──────────┐
      │         │   │findings  │  (individual issues)
      │         │   └──────────┘
      │         │
      │         └─→ ┌──────────────────┐
      │             │webhook_deliveries│  (webhook log)
      │             └──────────────────┘
      │
      ├─→ ┌──────────────┐
      │   │settings      │  (per-repo config)
      │   └──────────────┘
      │
      └─→ ┌──────────────┐
          │audit_log     │  (action history)
          └──────────────┘
```

---

## Universal Finding Record (Denormalized)

When returning a finding to the dashboard or API, include:

```python
{
    "id": 12345,
    "rule_id": "SQG001",
    "file_path": "requirements.txt",
    "line_start": 42,
    "line_end": 42,
    "confidence": "CERTAIN",
    "block_eligible": True,
    "message": "Package 'fake_pkg' does not exist in PyPI",
    "evidence": {
        "snippet": "fake_pkg==1.0.0",
        "context_before": ["flask==2.0.0"],
        "context_after": ["requests==2.28.0"]
    },
    "tool": "custom_registry_client",
    "fix_suggestion": "Replace 'fake_pkg' with a valid package name",
    "analyzer_version": "1.0.0",
    "rule_version": "1.0.0",
    "tool_version": "pypi_json_api"
}
```

---

## Migrations (Alembic)

The migration tree is `api/alembic/versions/` (configured in `api/alembic.ini`;
`api/alembic/env.py` takes its URL from `app.config.settings.database_url`, so the app
and the migration can never disagree about which database is live).

| Revision | Adds |
|---|---|
| `0001_baseline_schema` | The schema as it existed when Alembic was adopted. |
| `0002_finding_dismissals` | `finding_dismissals`: a claim, a pending adjudication, and `rule_id`/`input_class` copied at dismissal time. |
| `0003_tenant_schema` | `tenants`, `api_keys`, `scan_findings`, `scan_outbox`, `scans.tenant_id`, and PostgreSQL-only Force-RLS policies on the data tables. |
| `0004_legacy_columns` | The ten `scans` columns the startup list used to add (`progress`, `heartbeat_at`, the JSON blobs, the provenance set). Inspector-guarded, so it is a no-op on a fresh database. |

Run `alembic upgrade head` on deploy. `alembic downgrade base` is exercised by
`tests/test_migrations.py` on every suite run, because a revision with no working reverse
is a trap for the next operator — with one deliberate exception, stated where it lives:
`0004`'s `downgrade` is a NO-OP. Its columns are created by `0001` from the current model
metadata, so the upgrade adds nothing on a fresh database and a reverse that dropped
"every legacy column that exists" would delete data this revision never created
(`alembic downgrade -1` silently destroyed the JSON blobs and provenance columns for
every scan). The columns belong to `0001`'s snapshot.

---

# Tables added since the design draft

## `tenants` (migration 0003)

The customer record and its plan limit. `api_keys` and `tenants` are the CONTROL plane
and are deliberately NOT under row-level security: authenticating a request means reading
`api_keys` before any tenant context exists, so a tenant policy there would make login
impossible.

| Column | Type | Notes |
|---|---|---|
| `id` | INTEGER PK | |
| `slug` | VARCHAR(64) UNIQUE | The stable human key; alphanumeric with dashes. |
| `name` | VARCHAR(200) | |
| `scan_quota_per_day` | INTEGER | `0` means unlimited. A rolling 24h window, not midnight. |
| `active` | BOOLEAN | A deactivated tenant resolves to no key, not a 403. |
| `created_at` | TIMESTAMP | |

## `api_keys` (migration 0003)

**Hashes only.** `key_hash` is a SHA-256 of the raw token — SHA-256 is correct here
because the input is a 32-byte random value, not a human-chosen secret: there is no
dictionary to attack and the hash is a lookup key. The raw value is returned once, at
creation, and never stored. `revoked_at` non-null means the key resolves to nothing.

## `scan_findings` (migration 0003)

Findings normalized off `scans.findings_json` so they can be indexed, joined and counted.
`tenant_id` is denormalized so an RLS policy needs no subquery.
`UNIQUE (scan_id, occurrence_id)` makes the upsert idempotent, so re-persisting a scan
cannot double-count. The JSON stays the transport the dashboard reads; this table is what
a SQL query reads.

## `scan_outbox` (migration 0003, consumed since 2026-12-04)

A side effect staged in the SAME transaction as the row it belongs to, dispatched later.

| Column | Notes |
|---|---|
| `topic` | `scan.completed` today; a handler is registered per topic with `@outbox.handles`. |
| `payload` | JSON text. |
| `claimed_until` | Lease. Claiming is an atomic `UPDATE … RETURNING`, not `FOR UPDATE SKIP LOCKED` (whose lock ends with the selecting transaction). |
| `attempts`, `next_attempt_at` | Exponential backoff, 1 min doubling to a 6h cap. |
| `dispatched_at` | Set on success. Delivery is at-least-once, so a receiver must dedupe on `outbox_id`. |
| `last_error` | **The outcome of the last attempt**, not only errors: a dispatched row may carry `skipped: no destination`, and an empty value beside a `dispatched_at` means delivered without comment. |

## `finding_dismissals` (migration 0002)

A user saying "that finding is wrong" is evidence worth recording and worth nothing else
on its own. `adjudication_status` starts at `pending`; only an adjudicator's
`confirmed_fp`/`rejected` moves it, and recalibration applies ONLY `confirmed_fp`.
Otherwise dismissing everything would be the fastest way to switch the gate off.

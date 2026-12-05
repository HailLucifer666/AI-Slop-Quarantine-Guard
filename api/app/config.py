"""Pydantic Settings for environment-driven configuration."""

from pathlib import Path

from pydantic import model_validator
from pydantic_settings import BaseSettings
from sqlalchemy.engine import make_url

# Repo root (.../Code Workspace) holds the gitignored .env. Resolve it absolutely so
# the API loads secrets whether it's launched from api/ or the repo root.
_ENV_FILE = Path(__file__).resolve().parents[2] / ".env"

# api/ — where app.db has always actually lived. A relative sqlite URL is resolved
# against THIS, not the process CWD (see _resolve_sqlite_path).
_API_ROOT = Path(__file__).resolve().parents[1]

# Values an operator is likely to copy from a README, .env.example or compose file.
# Outside development these must fail closed: a published placeholder is a published
# secret, and the validator used to accept any non-empty string.
_PLACEHOLDER_SECRETS = frozenset({
    "dev_secret", "dev-secret", "your_webhook_secret_here", "changeme", "change-me",
    "secret", "password", "test", "example", "placeholder",
})
_MIN_SECRET_LENGTH = 16


def _is_real_secret(value: str) -> bool:
    v = value.strip()
    return len(v) >= _MIN_SECRET_LENGTH and v.lower() not in _PLACEHOLDER_SECRETS


def _resolve_sqlite_path(url_str: str) -> str:
    """Make a relative sqlite path absolute against api/, leaving other URLs alone.

    ``sqlite:///./app.db`` is resolved against the process working directory, so the
    API launched from api/ and a worker launched from the repo root silently read and
    write two DIFFERENT database files — the worker completes scans into one while the
    dashboard reads stale rows from the other. This already happened here: api/app.db
    is the live 660KB database, and a second 0-byte app.db sits at the repo root.

    Parsed with ``make_url`` rather than counting slashes, because an absolute Windows
    path (``sqlite:///C:/db/app.db``) has the same three slashes as a relative POSIX one.
    """
    try:
        url = make_url(url_str)
    except Exception:  # noqa: BLE001 — let create_async_engine raise its own clearer error
        return url_str
    if not url.drivername.startswith("sqlite"):
        return url_str
    database = url.database
    if not database or database == ":memory:" or Path(database).is_absolute():
        return url_str
    return url.set(database=str((_API_ROOT / database).resolve())).render_as_string(hide_password=False)


class Settings(BaseSettings):
    """Application configuration from environment variables.

    REDIS_URL: Redis connection string (e.g., redis://localhost:6379).
    DATABASE_URL: Database connection string (e.g., postgresql://...).
    GITHUB_WEBHOOK_SECRET: Webhook HMAC secret.
    GITHUB_APP_ID: GitHub App ID.
    GITHUB_APP_PRIVATE_KEY: GitHub App private key (PEM format).
    DISABLED_ANALYZERS: Comma-separated analyzer IDs to disable (kill-switch).
    """

    redis_url: str = "redis://localhost:6379"
    database_url: str = "sqlite:///./app.db"
    github_webhook_secret: str = ""
    github_app_id: str = ""
    github_app_private_key: str = ""
    github_app_private_key_path: str = ""
    disabled_analyzers: str = ""
    # Defaults to production so a deploy that forgets ENVIRONMENT fails closed. The
    # secrets check below keys off this field, so defaulting it to "development" made
    # the guard depend on the operator setting the very variable that says this IS
    # production — and a miss meant forgeable webhooks, an open scan API, and
    # local-folder scans, all silently. You opt IN to development (.env.example does).
    environment: str = "production"
    # Set ONLY by the `sqg` console entry point (app/cli_entry.py), before app.config
    # is imported. A CLI process accepts no webhooks and serves no scan API, so the
    # server-only requirements below (webhook secret AND API key) do not describe it.
    # This is not a new bypass class: an operator can already turn the guard off with
    # ENVIRONMENT=development; this flag only lets a process that genuinely is not the
    # server say so. main.py and worker.run_worker call assert_server_entrypoint() and
    # refuse to start if the flag was inherited from a shared environment.
    sqg_cli: bool = False
    dashboard_url: str = ""
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    llm_base_url: str = "https://integrate.api.nvidia.com/v1"
    llm_model: str = "minimaxai/minimax-m3"
    llm_api_key: str = ""
    # Scan-API protection. API_KEY empty => open (dev/demo); set it to require an
    # X-API-Key header on scan creation. RATE_LIMIT_PER_MINUTE bounds requests per
    # client IP even in open mode (<=0 disables).
    api_key: str = ""
    rate_limit_per_minute: int = 60
    # The adjudication credential (Wave 3C). A dismissal verdict moves a rule's measured
    # precision, so it needs a credential the reporter cannot forge. Empty means the
    # endpoint REFUSES (503) rather than opening — see api_security.require_adjudicator.
    admin_api_key: str = ""
    # Multi-tenant mode. OFF by default: the current product is one install, and
    # turning tenancy on changes what a scan request must present. When ON, every scan
    # creation needs a live tenant API key and is counted against that tenant's daily
    # quota — see api_security.tenant_context.
    tenant_mode: bool = False
    # Where the outbox sends `scan.completed`. Empty is a valid, HONEST configuration:
    # the dispatcher marks the row dispatched and records "skipped: no destination", so
    # the row says what happened instead of looking like a delivery that vanished.
    notify_webhook_url: str = ""

    # Scan budgets. There is deliberately no fixed file-count or total-byte cap:
    # SCAN_MEMORY_BUDGET_MB=0 derives the ceiling from available RAM (40%, floor
    # 512 MB), so a repository is read in full whenever the machine can hold its
    # text. The per-file and lockfile caps stay because a single 500 MB source file
    # is pathological, not source. Every value is an env override; see .env.example.
    scan_memory_budget_mb: int = 0
    scan_file_max_bytes: int = 1 * 1024 * 1024
    scan_lockfile_max_bytes: int = 8 * 1024 * 1024
    scan_clone_timeout_s: int = 300
    # 0 = derive from ingested size (90s base + 20ms per file). A positive value is
    # an explicit ceiling for operators who need one.
    scan_rule_timeout_s: float = 0.0
    scan_ast_cache_entries: int = 256
    scan_ast_cache_bytes: int = 64 * 1024 * 1024
    # Where the API spools an uploaded zip and the worker reads it. Empty = the OS
    # temp dir (same host for local runs); compose mounts a shared named volume.
    upload_dir: str = ""

    class Config:
        env_file = str(_ENV_FILE)
        case_sensitive = False

    @property
    def disabled_analyzer_ids(self) -> set[str]:
        """Rule IDs (SQG001..SQG007) the kill-switch disables, parsed from the
        comma-separated DISABLED_ANALYZERS env var (case-insensitive)."""
        return {x.strip().upper() for x in self.disabled_analyzers.split(",") if x.strip()}

    @model_validator(mode="after")
    def _anchor_sqlite_to_api_dir(self) -> "Settings":
        """Resolve a relative sqlite path so every launch method uses one database."""
        self.database_url = _resolve_sqlite_path(self.database_url)
        return self

    @model_validator(mode="after")
    def _require_secrets_outside_development(self) -> "Settings":
        """Fail fast rather than silently run wide open outside development.

        An empty GITHUB_WEBHOOK_SECRET makes ``hmac.new(b"", body)`` trivially
        forgeable — any well-formed signature validates, so anyone could forge a
        PR webhook and drive the worker with attacker-chosen data. An empty
        API_KEY leaves scan creation/reads open to anyone. Both are fine in
        development/demo (the default), never outside it.
        """
        if self.environment != "development" and not self.sqg_cli:
            if not _is_real_secret(self.github_webhook_secret):
                raise ValueError(
                    "GITHUB_WEBHOOK_SECRET must be a real secret outside development "
                    f"({_MIN_SECRET_LENGTH}+ characters, not a published placeholder)"
                )
            if not _is_real_secret(self.api_key):
                raise ValueError(
                    "API_KEY must be a real secret outside development "
                    f"({_MIN_SECRET_LENGTH}+ characters, not a published placeholder)"
                )
        return self


settings = Settings()


def assert_server_entrypoint(entrypoint: str) -> None:
    """Refuse to run the API or worker with the CLI's marker set.

    ``sqg_cli`` skips the two server-secret requirements, which is correct only for a
    process that accepts no webhooks and serves no scans. A shared environment
    (docker-compose env_file, a Kubernetes ConfigMap, an exported shell variable) can
    hand ``SQG_CLI=1`` to a server too; this turns that inheritance into a startup
    failure instead of a silently forgeable webhook and an open scan API.
    """
    if settings.sqg_cli:
        raise RuntimeError(
            f"SQG_CLI=1 is set but {entrypoint} is a server entry point. That marker "
            "belongs to the local sqg CLI and must not be present in a server's "
            "environment; unset it before starting the API or worker."
        )

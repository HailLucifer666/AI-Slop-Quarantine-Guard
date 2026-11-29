"""One redaction boundary for every finding, log line, and outbound prompt.

SQG002 masks its own evidence, but a credential can share a line with a SAST sink,
a TODO, or a placeholder. Those other findings used to retain the whole source line,
which then reached worker logs, SQLite/JSON, the API, PR comments and the optional
LLM. This module owns the credential patterns and masks original spans before any
hash or sink sees them (CR-HARDENING finding 7).
"""

import logging
import re
from typing import Any, List, Optional
from urllib.parse import urlsplit, urlunsplit

REDACTION_MARKER = "[REDACTED]"

# Shared with SQG002 so detection and redaction can never drift.
CREDENTIAL_WORD_SRC = r"secret|token|pass(?:word|wd|phrase)|pwd|api[_-]?key|access[_-]?key"

CERTAIN_SECRET_PATTERNS: List[tuple[str, re.Pattern]] = [
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("Stripe live secret key", re.compile(r"\bsk_live_[A-Za-z0-9]{24,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    (
        "private key block",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ),
]

# Generic credential-named assignments. Deliberately broader than SQG002's
# detection regex (no length/entropy floor): sanitization should over-mask rather
# than leave a short real value in an evidence line.
_CREDENTIAL_ASSIGNMENT = re.compile(
    rf"""(?P<name>["']?\b\w*(?:{CREDENTIAL_WORD_SRC})\w*\b["']?)"""
    r"""\s*[:=]\s*(?P<value>['"][^'"]*['"])""",
    re.IGNORECASE,
)
_CREDENTIAL_ASSIGNMENT_UNQUOTED = re.compile(
    rf"""^(?P<name>[ \t]*\w*(?:{CREDENTIAL_WORD_SRC})\w*[ \t]*=[ \t]*)"""
    r"""(?P<value>\S+)[ \t]*$""",
    re.IGNORECASE | re.MULTILINE,
)

_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"
    r".*?(?:-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
# Long base64 lines are key material / opaque secrets. Mask standalone lines so a
# PEM body survives neither central sanitization nor a log formatter.
_BASE64_BLOB = re.compile(r"(?m)^[A-Za-z0-9+/]{40,}={0,2}$")
# Credentials embedded in a URL (Redis/Postgres/HTTP). Keep the scheme+host visible
# so diagnostics remain useful; remove the userinfo.
_URL_USERINFO = re.compile(
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*://)[^/\s:@]+:[^@\s/]+@"
)


def mask_secret(_secret: str) -> str:
    """Deterministic marker for a detected secret; never keeps head/tail fragments."""
    return REDACTION_MARKER


def redact_text(text: Optional[str]) -> Optional[str]:
    """Redact credential-shaped spans in arbitrary text while preserving context."""
    if not text:
        return text
    cleaned = _PRIVATE_KEY_BLOCK.sub("[REDACTED PRIVATE KEY]", text)
    cleaned = _URL_USERINFO.sub(rf"\g<scheme>{REDACTION_MARKER}@", cleaned)
    for _label, pattern in CERTAIN_SECRET_PATTERNS:
        cleaned = pattern.sub(REDACTION_MARKER, cleaned)
    cleaned = _BASE64_BLOB.sub(REDACTION_MARKER, cleaned)
    cleaned = _CREDENTIAL_ASSIGNMENT.sub(
        lambda m: f"{m.group('name')} = {REDACTION_MARKER}", cleaned
    )
    cleaned = _CREDENTIAL_ASSIGNMENT_UNQUOTED.sub(
        lambda m: f"{m.group('name')!s}{REDACTION_MARKER}", cleaned
    )
    return cleaned


def redact_finding(finding: Any) -> Any:
    """Sanitize all human/source text on a Finding before hashes or output sinks."""
    finding.message = redact_text(getattr(finding, "message", ""))
    finding.fix_suggestion = redact_text(getattr(finding, "fix_suggestion", None))
    evidence = getattr(finding, "evidence", None)
    if evidence is not None:
        evidence.snippet = redact_text(getattr(evidence, "snippet", ""))
        evidence.context_before = [
            redact_text(line) or "" for line in getattr(evidence, "context_before", [])
        ]
        evidence.context_after = [
            redact_text(line) or "" for line in getattr(evidence, "context_after", [])
        ]
    remediation = getattr(finding, "remediation", None)
    if remediation is not None:
        remediation.text = redact_text(getattr(remediation, "text", "")) or ""
        remediation.suggested_replacement = redact_text(
            getattr(remediation, "suggested_replacement", None)
        )
        remediation.basis = redact_text(getattr(remediation, "basis", "")) or ""
    return finding


def redact_findings(findings: List[Any]) -> List[Any]:
    """Apply :func:`redact_finding` to a list in place and return it."""
    for finding in findings:
        redact_finding(finding)
    return findings


def sanitize_url_origin(url: str) -> str:
    """Render scheme+host+port+path with credentials and query removed."""
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        if not hostname:
            return "[invalid-url]"
        host = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
        netloc = f"{host}:{parsed.port}" if parsed.port else host
        return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
    except (ValueError, TypeError):
        return "[invalid-url]"


class RedactingFormatter(logging.Formatter):
    """Format first, then redact — including exception text and traceback rendering."""

    def format(self, record: logging.LogRecord) -> str:
        return redact_text(super().format(record)) or ""


def configure_redacting_logging(
    level: int = logging.INFO,
    fmt: str = "%(asctime)s %(levelname)s %(name)s %(message)s",
) -> None:
    """Install the redacting formatter on root handlers (idempotent)."""
    logging.basicConfig(level=level, format=fmt)
    for handler in logging.getLogger().handlers:
        if not isinstance(handler.formatter, RedactingFormatter):
            handler.setFormatter(RedactingFormatter(fmt))

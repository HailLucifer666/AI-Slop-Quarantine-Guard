"""SQG002 — leaked-secret detector (Phase 3, offline regex, no external tool).

Scans newly added lines for credential material. Two tiers:

* CERTAIN / block-eligible — structurally distinctive tokens whose shape makes a
  false positive near-impossible (AWS AKIA ids, GitHub ghp_ tokens, Stripe
  sk_live_ keys, Slack xox tokens, Google AIza keys, PEM private-key headers).
  These are the only secrets we'd block a PR on.
* HIGH / advisory — generic `secret = "..."` style assignments. Real but
  FP-prone (test fixtures, placeholders), so surfaced, never blocked.
* Downgraded — a distinctive match in a test/example/doc path, or with a
  placeholder body (single-line PEM, truncating ellipsis), is surfaced as
  advisory, never block-eligible. We never block on illustrative material.

An allowlist neutralises the well-known non-secrets (AWS's documented EXAMPLE
key, `your_key_here`, env-var references). Secret values are always redacted in
findings — they must never be echoed into PR comments or logs.

No network, no verification, no entropy guessing — distinctive shapes only,
which is where regex secret-scanning actually earns trust.
"""

import math
import re
from typing import List

from app.diff import parse_diff
from app.redaction import (
    CERTAIN_SECRET_PATTERNS as _CERTAIN_PATTERNS,
    CREDENTIAL_WORD_SRC as _CRED_WORD_SRC,
    mask_secret as _redact,
)

from .base import Confidence, Evidence, Finding, Witness
from .paths import in_test_path, is_doc_path

RULE_ID = "SQG002"

# Substrings that mark a value as a deliberate non-secret (examples, templates,
# env-var references). Case-insensitive membership test on the whole line.
_ALLOWLIST = (
    "example",
    "your_",
    "your-",
    "yourkey",
    "placeholder",
    "changeme",
    "change-me",
    "redacted",
    "dummy",
    "<your",
    "xxxxxx",
    "os.environ",
    "os.getenv",
    "getenv",
    "process.env",
    "${",
    "{{",
)

# A substantial base64 line — the body of a real PEM key. Illustrative/bare headers
# (a detection-pattern example in a doc, a header with no key material) have none.
_PEM_BODY = re.compile(r"^[A-Za-z0-9+/]{32,}={0,2}$")

# Paths where a distinctive token is almost always intentional test/sample material
# are classified by the SHARED classifier (analyzers/paths.py) — SQG001 uses the same
# vocabulary, and scan #20 (openai/codex-security) proved a private copy drifts: the
# old local regex missed `tests-ts/`, `cli-fixtures.ts` and `evals/` and two fixture
# tokens came out CERTAIN. We still SURFACE test-path tokens, but downgrade them from
# CERTAIN/block-eligible to HIGH/advisory — blocking a PR on a known test fixture
# would violate the "never falsely block" promise.

# Files that are illustrative by nature — examples, templates, docs. A "secret" here
# is almost always a placeholder showing the expected shape (e.g. .env.example,
# docker-compose example values, a key snippet in docs), so a distinctive match is
# surfaced as HIGH/advisory rather than block-eligible. Documentation extensions are
# NOT listed here: they come from the shared ``is_doc_path`` vocabulary, because a
# hand-kept copy of them is exactly how ``.mdx`` was missed (scan #42, 2026-12-02).
# That produced 111 non-blocking SQG003 documentation findings — the same class of
# false positive here would have been a blockable secret, which is why this detector
# shares the vocabulary rather than keeping a fifth copy.
_EXAMPLE_PATH = re.compile(
    r"(?:^|/)(?:docs?|examples?|samples?)(?:/|$)"
    r"|\.(?:example|sample|dist|template)(?:$|\.)"
    r"|(?:^|/)\.env\.[^/]*example"
    r"|(?:^|/)\.env(?:\.[^/]*)?\.local$"  # .env.local / .env.production.local — local, gitignored, not a committed leak
    r"|(?:^|/)docker-compose"  # compose files carry local/dev/test config, not real leaks
    r"|(?:^|/)readme",
    re.IGNORECASE,
)

# One canonical credential-word family — imported from app.redaction so the
# detector, the redactor and the label-echo check can never drift.
_CRED_WORD = re.compile(_CRED_WORD_SRC, re.IGNORECASE)

# HIGH tier: a credential-named identifier assigned a quoted literal >= 8 chars.
_ASSIGNMENT = re.compile(
    rf"""(?P<name>\b\w*(?:{_CRED_WORD_SRC})\w*\b)"""
    r"""\s*[:=]\s*['"](?P<value>[^'"]{8,})['"]""",
    re.IGNORECASE,
)

# .env files (dotenv format) use bare KEY=value with no quotes — _ASSIGNMENT above
# never matches that shape, so a real hardcoded secret there was invisible. Scoped
# strictly to .env* paths: applying an unquoted match to ordinary source code would
# flag variable-to-variable/function-call assignments (`password = get_password()`)
# as if they were hardcoded literals.
_DOTENV_PATH = re.compile(r"(?:^|/)\.env(?:\.[^/]*)?$", re.IGNORECASE)
_ASSIGNMENT_UNQUOTED = re.compile(
    rf"""^\s*(?P<name>\w*(?:{_CRED_WORD_SRC})\w*)"""
    r"""\s*=\s*(?P<value>\S{8,})\s*$""",
    re.IGNORECASE,
)

# Identifier prefixes/suffixes that denote UI error codes, i18n keys, keychain service
# names, header names, or config metadata — NEVER a hardcoded credential value.
# Applied ONLY to the generic HIGH tier (never to distinctive CERTAIN tokens).
_NONSECRET_NAME_PREFIXES = (
    "needs_", "missing_", "invalid_", "err_", "error_", "msg_", "label_",
)
_NONSECRET_NAME_SUFFIXES = (
    "_not_found", "_required", "_missing", "_invalid", "_error", "_err",
    "_message", "_msg", "_label", "_title", "_hint", "_placeholder",
    "_service", "_header", "_env", "_env_var", "_var", "_file", "_path",
    "_url", "_uri", "_endpoint", "_host", "_port", "_scope", "_audience",
    "_issuer", "_prefix", "_suffix", "_regex", "_pattern", "_format",
    "_type", "_kind", "_mode", "_state", "_status", "_event", "_metric",
    "_key_name", "_token_name", "_cookie", "_cookies",
)

_COOKIE_PREFIXES = ("__host-", "__secure-")
_RUST_CFG_TEST = re.compile(r"^\s*#\[cfg\(test\)\]")


def _is_minified_line(content: str) -> bool:
    """True for minified/bundled single lines (>500 chars, <10% whitespace)."""
    if len(content) <= 500:
        return False
    ws = sum(1 for ch in content if ch.isspace())
    return (ws / len(content)) < 0.10


def _is_nonsecret_name(name: str) -> bool:
    low = name.lower()
    return low.startswith(_NONSECRET_NAME_PREFIXES) or low.endswith(_NONSECRET_NAME_SUFFIXES)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_valid_github_pat(token: str) -> bool:
    """Distinguish a real GitHub fine-grained PAT from a snake_case identifier like
    ``github_pat_required_prefix_length`` (audit QW4). Real PAT payloads (and pinned
    synthetic fixtures like ``github_pat_SYNTHETIC_GITHUB_PAT_123``) carry digits
    and/or mixed-case alphanumerics; pure-letter snake_case identifiers do not."""
    body = token[len("github_pat_"):]
    if re.fullmatch(r"[A-Za-z0-9]{22}_[A-Za-z0-9]{59}", body):
        return True
    has_digit = any(ch.isdigit() for ch in body)
    has_upper = any(ch.isupper() for ch in body)
    has_lower = any(ch.islower() for ch in body)
    return has_digit or (has_upper and has_lower)


# Value-level tells that a credential-named assignment is NOT a real secret — applied
# only to the generic HIGH tier (never to distinctive CERTAIN tokens). Targets the
# observed false-positive families: SDK marker strings, public OAuth endpoints, config
# enums/audiences, env-var references, masked/doc values, and ALL_CAPS placeholders.
_NONSECRET_WORDS = (
    "stub", "fake", "sample", "example", "dummy", "placeholder", "changeme",
    "redacted", "managed-by", "managed_by", "original_value", "not-a", "not_a",
    "localhost", "your_", "your-", "todo", "dev-", "synthetic",
)
# A value that is a URI/URN/scheme reference is an endpoint, audience, or constant
# (e.g. an OAuth grant-type URN `urn:ietf:params:oauth:grant-type:token-exchange`),
# not a credential.
_URL_VALUE = re.compile(r"^(?:https?://|urn:|mailto:|data:|file://|ftp://|tel:)", re.IGNORECASE)
_ENV_REF_VALUE = re.compile(r"^\$\{?\w+\}?$")


def _is_sequential_placeholder(v: str) -> bool:
    """A keyboard/sequential numeric placeholder like ``1234567890`` or ``0123456789``
    — its digits form one consecutive run, which a real key's never do."""
    if not v.isdigit() or len(v) < 8:
        return False
    u = sorted(set(v))
    return len(u) >= 6 and (ord(u[-1]) - ord(u[0])) == len(u) - 1
# A lowercase slug / dotted identifier — a config value, reverse-DNS keychain service
# ID (`com.codebuff.byok.v1`), or audience, not a high-entropy random secret. Short
# version tags (`v1`, `v2`) are allowed; arbitrary digit-bearing passwords are NOT.
_SLUG_VALUE = re.compile(r"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$")
_REVERSE_DNS = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z0-9-]+){2,}$")
# ALL_CAPS constant or dunder sentinel (`__FREEBUFF_OWNER_START__`).
_CONST_VALUE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
_DUNDER_SENTINEL = re.compile(r"^__[A-Za-z0-9_]+__$")

# A lowercase, colon-namespaced identifier (`wikipedia_enterprise:access_token`).
# Every segment must start with a lowercase letter, so a word-like prefix followed
# by a random token (`svc:9Qm2Lx8...`) is NOT covered.
#
# Matching this shape ALONE no longer suppresses anything (CR-HARDENING probe,
# 2026-11-29): the old unconditional suppression hid real colon-separated
# credentials (`db_password = "primary:ks93hw2mfb30xqz5va8lk4"`) because they
# shared the shape. Suppression now requires evidence the value is a storage
# LOCATION, in `_looks_nonsecret_value` — see the branch there.
_NAMESPACED_ID = re.compile(r"^[a-z][a-z0-9_.-]*(?::[a-z][a-z0-9_.-]*)+$")

# Assignment-name words that mark the value as a storage REFERENCE (a cache key,
# queue name, config path) rather than credential material. Deliberately narrow,
# and deliberately directioned: a reference suffix missing here costs at worst one
# advisory FP (surfacing is the fail-safe direction for a secret scanner); a
# credential word wrongly ignored here would suppress a real secret.
_REFERENCE_NAME_SUFFIXES = (
    "_key", "_name", "_id", "_prefix", "_namespace",
    "_topic", "_queue", "_channel", "_field", "_attr", "_column",
)
# Credential-head vocabulary that disqualifies a `_key`-style name from being a
# reference: Flask's SECRET_KEY, AWS access keys and api_key-style names hold
# real credentials. Bare "token" is deliberately NOT here — the original
# scan #38 case (REDIS_TOKEN_KEY) is a token's cache slot, not a token, and
# token-named assignments keep the value-level checks instead.
_CREDENTIAL_HEAD_NAME = re.compile(
    r"password|passphrase|passwd|pwd|api[_-]?key|access[_-]?key|secret",
    re.IGNORECASE,
)


def _is_reference_name(name: str) -> bool:
    """True when the assignment itself names a storage location (ends in a
    reference suffix and carries no credential-head word)."""
    low = name.lower()
    return low.endswith(_REFERENCE_NAME_SUFFIXES) and not _CREDENTIAL_HEAD_NAME.search(low)

# A quoted value that reads as an English phrase — letters, spaces, apostrophes,
# hyphens, optional sentence punctuation, never a digit or symbol. Quoted tier only.
_PROSE_VALUE = re.compile(r"^[A-Za-z][A-Za-z' \-]*[.!?]?$")


def _looks_nonsecret_value(value: str, name: str = "") -> bool:
    v = value.strip()
    if not v:
        return True
    if _URL_VALUE.match(v) or _ENV_REF_VALUE.match(v):
        return True
    # Shell command substitution (`$(...)` / backticks) is dynamic runtime execution,
    # CLI flags (`--print-proxy-auth-token`) and cookie-name prefixes (`__Host-*`,
    # `__Secure-*`) are constants — never stored credentials (Scan #31).
    if v.startswith(("$(" , "`", "--")):
        return True
    if v.lower().startswith(_COOKIE_PREFIXES):
        return True
    if "***" in v or "..." in v or "…" in v:
        return True
    if _is_sequential_placeholder(v):
        return True
    if len(set(v)) <= 3:  # e.g. "00000000", "abababab" — too low-entropy for a secret
        return True
    low = v.lower()
    if any(w in low for w in _NONSECRET_WORDS):
        return True
    if _DUNDER_SENTINEL.match(v) or _CONST_VALUE.match(v):
        return True
    if _REVERSE_DNS.match(v):
        return True
    if _SLUG_VALUE.match(v) and not any(ch.isdigit() for ch in v):
        return True
    # Scan #38 (firecrawl, 2026-11-27): `REDIS_TOKEN_KEY = "wikipedia_enterprise:
    # access_token"` was reported as a hardcoded credential. A namespaced identifier
    # can be the key a token is stored under — but the SHAPE alone does not prove it
    # (CR-HARDENING probe, 2026-11-29: real colon-separated credentials share the
    # shape and were suppressed wholesale). Suppression now needs corroboration:
    if _NAMESPACED_ID.match(v):
        # Explicit storage-reference naming (cache_key/session_key/…_id) — an index
        # or path, whatever the value looks like. Credential-head names (secret_key,
        # api_key, …password) never qualify — see _CREDENTIAL_HEAD_NAME.
        if _is_reference_name(name):
            return True
        # Letters-only segments are location evidence too (service:object paths) —
        # but ONLY without a credential-head name, because lowercase human
        # passphrases are letters-only as well (`password = "vault:correct-horse-
        # battery-staple"` must surface). Residual: a letters-only passphrase under
        # a generic token-ish name is treated as a location — the value's shape is
        # indistinguishable from a config path, and this rule stays advisory.
        if not any(ch.isdigit() for ch in v) and not _CREDENTIAL_HEAD_NAME.search(name):
            return True
        # Everything else (digit-bearing, or letters-only under a credential-head
        # name): fall through to the entropy floor and beyond — the lowercase-colon
        # shape suppresses nothing on its own.
    # Entropy floor for non-spacey tokens: real random secrets/passwords exceed 2.7
    # bits/char; repetitive or low-entropy identifiers do not.
    if " " not in v and _shannon_entropy(v) < 2.7:
        return True
    return False


def _is_label_echo(name: str, value: str) -> bool:
    """True if a quoted value reads as an English phrase AND echoes the credential
    word in its own key's name (normalized so ``api_key`` matches ``"API key"``).
    UI labels and error messages echo by design; real passphrases do not."""
    m = _CRED_WORD.search(name)
    if not (" " in value and bool(_PROSE_VALUE.match(value)) and m is not None):
        return False
    cred_norm = re.sub(r"[_-]+", " ", m.group(0).lower())
    val_norm = re.sub(r"[_-]+", " ", value.lower())
    return cred_norm in val_norm


def _is_allowlisted(line: str) -> bool:
    low = line.lower()
    return any(token in low for token in _ALLOWLIST)


# Marker words that make a DISTINCTIVE token self-identifying as fake. Checked
# INSIDE the matched token only — never the surrounding window. A marker word
# next to a real token is attacker-controlled (a comment is free), so the
# ±20-char window allowlist above deliberately gains no new vocabulary; this
# check reads the token the pattern itself matched. Scan #20 (openai/codex-security)
# fired CERTAIN / block-eligible on the literal "github_pat_SYNTHETIC_GITHUB_PAT_123".
_TOKEN_MARKERS = ("synthetic", "not-a-real", "not_real")


def _token_carries_marker(token: str) -> bool:
    low = token.lower()
    return any(marker in low for marker in _TOKEN_MARKERS)


# How far either side of a match the allowlist/placeholder checks look. Scoped to
# a window around the match — NOT the whole line — so a real secret sharing a line
# with an unrelated mention of `os.environ`/an ellipsis (e.g. in a trailing comment)
# isn't silently dropped or downgraded. A real placeholder/allowlist marker for a
# given credential sits right next to it (the value itself, or an inline comment
# immediately before/after); an unrelated one elsewhere on a long line does not.
_MATCH_WINDOW = 20


def _window(content: str, start: int, end: int) -> str:
    return content[max(0, start - _MATCH_WINDOW):end + _MATCH_WINDOW]


def _certain(label: str, match: str, path: str, line: int) -> Finding:
    # A validated provider token is PROVEN because the token's own published format is
    # the authority: prefix, length and alphabet all checked, and the witness records
    # the span so a reader can look at the exact line. `token_format` is a proof
    # substrate, not an inference — it is checked against the provider's rule, not
    # guessed from context.
    return Finding(
        category="secret",
        confidence=Confidence.CERTAIN,
        block_eligible=True,
        file_path=path,
        line_start=line,
        line_end=line,
        message=f"{label} detected at line {line}: '{_redact(match)}'",
        evidence=Evidence(snippet=f"{label}: {_redact(match)}"),
        tool="regex",
        rule_id=RULE_ID,
        context_engine="token_format",
        witness=Witness(
            kind="source_span",
            authority=f"{path}:{line}",
            observed=f"{label} matched its provider's published format",
        ),
        fix_suggestion="Remove the secret, rotate it, and load it from an environment variable.",
    )


def _certain_in_test(label: str, match: str, path: str, line: int) -> Finding:
    """Distinctive token in a test/fixture path — surfaced as HIGH advisory, never blocked."""
    return Finding(
        category="secret",
        confidence=Confidence.HIGH,
        block_eligible=False,
        file_path=path,
        line_start=line,
        line_end=line,
        message=f"{label} in a test/fixture path at line {line}: '{_redact(match)}' — advisory, not blocked",
        evidence=Evidence(snippet=f"{label} (test fixture): {_redact(match)}"),
        tool="regex",
        rule_id=RULE_ID,
        fix_suggestion="If this is a real credential, remove and rotate it; if it's intentional test material, you can ignore this.",
    )


def _looks_placeholder(content: str) -> bool:
    """A matched key/token that is plainly illustrative, not real material: a
    truncating ellipsis, or a PEM whose BEGIN and END markers sit on a single line
    (an inline string literal with \\n escapes — a real key spans many lines)."""
    if "..." in content or "…" in content:
        return True
    if "-----END" in content:  # whole PEM crammed onto one line == example literal
        return True
    return False


def _has_key_body(added: list[tuple[int, str]], idx: int) -> bool:
    """True if a real PEM key body follows the BEGIN header at ``idx``.

    A genuine private key has substantial base64 body lines after its header; a
    bare or illustrative header (e.g. ``-----BEGIN RSA PRIVATE KEY-----`` listed
    as a detection pattern in a security doc, or three stacked header examples)
    has none. Scanning the following added lines of the same file for base64 body
    is what separates a real, provable key from an illustrative header — so we
    only block on the former. RFC-1421 headers (Proc-Type/DEK-Info) and blank
    lines between header and body are tolerated by scanning a short window.
    """
    for _, line in added[idx + 1 : idx + 41]:
        stripped = line.strip()
        if stripped.startswith("-----BEGIN") or stripped.startswith("-----END"):
            # Another PEM section started before any body line appeared: base64
            # after this point belongs to THAT section (e.g. a certificate example
            # following our bare header), not to the key we are checking.
            return False
        if _PEM_BODY.match(stripped):
            return True
    return False


# A substantial base64 run inside the SAME physical line as the BEGIN header — key
# material crammed into a string literal (how env files and compose embed keys).
_INLINE_BODY = re.compile(r"[A-Za-z0-9+/]{32,}")


def _has_inline_body(after_header: str) -> bool:
    """True if the text after a BEGIN header on the same physical line carries
    real-looking key material — a substantial base64 run with no truncation.

    ``after_header`` is everything following the matched header on the line. A
    truncated skeleton (``-----BEGIN ...\\nMIIEpA...\\n-----END ...``) contains a
    literal ``...``/`…` where body characters would be, and is never real material.
    """
    if "..." in after_header or "…" in after_header:
        return False
    return bool(_INLINE_BODY.search(after_header))


def _advisory(label: str, match: str, path: str, line: int, note: str) -> Finding:
    """A distinctive token downgraded from CERTAIN to HIGH/advisory (example/doc path
    or placeholder body) — surfaced, but never block-eligible."""
    return Finding(
        category="secret",
        confidence=Confidence.HIGH,
        block_eligible=False,
        file_path=path,
        line_start=line,
        line_end=line,
        message=f"{label} {note} at line {line}: '{_redact(match)}' — advisory, not blocked",
        evidence=Evidence(snippet=f"{label}: {_redact(match)}"),
        tool="regex",
        rule_id=RULE_ID,
        fix_suggestion="If this is a real credential, remove and rotate it; if it's an example/placeholder, you can ignore this.",
    )


def _high(name: str, value: str, path: str, line: int) -> Finding:
    return Finding(
        category="secret",
        confidence=Confidence.HIGH,
        block_eligible=False,
        file_path=path,
        line_start=line,
        line_end=line,
        message=f"Possible hardcoded credential '{name}' at line {line}: '{_redact(value)}'",
        evidence=Evidence(snippet=f"{name} = {_redact(value)}"),
        tool="regex",
        rule_id=RULE_ID,
        fix_suggestion="If this is a real credential, move it to an environment variable.",
    )


async def check_secrets(diff: str, repo_context: dict) -> List[Finding]:
    """Detect leaked secrets on added lines. CERTAIN tier blocks; HIGH advises."""
    findings: List[Finding] = []

    # Group added lines per file (parse_diff yields them in order) so a PEM header
    # can look ahead for its key body — a bare header is not a provable secret.
    by_file = repo_context.get("added_by_file")
    if by_file is None:
        by_file = {}
        for path, line, content in parse_diff(diff):
            by_file.setdefault(path, []).append((line, content))

    for path, added in by_file.items():
        in_test = in_test_path(path)
        in_example = bool(_EXAMPLE_PATH.search(path)) or is_doc_path(path)
        is_rust = path.lower().endswith(".rs")
        in_rust_test_block = False
        for idx, (line, content) in enumerate(added):
            if is_rust and _RUST_CFG_TEST.match(content):
                in_rust_test_block = True
            line_in_test = in_test or in_rust_test_block
            matched = False
            for label, pattern in _CERTAIN_PATTERNS:
                m = pattern.search(content)
                if not m:
                    continue
                if label == "GitHub fine-grained token" and not _is_valid_github_pat(m.group(0)):
                    continue  # snake_case identifier like github_pat_required_prefix_length
                if _is_allowlisted(m.group(0)):
                    matched = True  # self-identifying example token (e.g. AWS's documented EXAMPLE key)
                    break
                # A token whose own value carries a fake-marker word is self-identifying
                # fixture material — downgraded on every path (the value, not the
                # surroundings, is what speaks here).
                if _token_carries_marker(m.group(0)):
                    findings.append(
                        _advisory(label, m.group(0), path, line, "(marker word inside the token value)")
                    )
                    matched = True
                    break
                # A private-key header with no key material anywhere near it — a bare
                # header quoted in a doc or this detector's own docstring, or a
                # truncated `...` skeleton in an env value — is structurally not a
                # secret: nothing to surface on ANY path, and it must never fall
                # through to _certain below (that would falsely block).
                if label == "private key block":
                    multi_line_body = _has_key_body(added, idx)
                    inline_body = _has_inline_body(content[m.end():])
                    if not multi_line_body and not inline_body:
                        # Nothing to surface — and nothing real matched, so do NOT
                        # set the one-finding-per-line veto: a generic credential
                        # assignment sharing this line must still be examined by
                        # the tier below.
                        continue
                    if inline_body and not multi_line_body:
                        # Real-shaped key material crammed onto one line (an env-var
                        # string literal). Surfaced as advisory on every path — a
                        # one-line literal is never upgraded to CERTAIN, so the
                        # blocking surface is unchanged by this branch.
                        findings.append(_advisory(label, m.group(0), path, line, "inline one-line key literal"))
                        matched = True
                        break
                    # A multi-line key body follows: real key material — existing tiers.
                if line_in_test:
                    finding = _certain_in_test(label, m.group(0), path, line)
                elif in_example:
                    finding = _advisory(label, m.group(0), path, line, "in an example/template file")
                elif _looks_placeholder(_window(content, m.start(), m.end())):
                    finding = _advisory(label, m.group(0), path, line, "(placeholder, not a real key)")
                else:
                    finding = _certain(label, m.group(0), path, line)
                findings.append(finding)
                matched = True
                break
            if matched:
                continue  # one finding per line; CERTAIN wins over HIGH

            if _is_minified_line(content):
                continue
            a = _ASSIGNMENT.search(content)
            if a is not None and _is_label_echo(a.group("name"), a.group("value")):
                # Quoted tier only: a phrase value that echoes its own credential
                # name is a UI label, not a credential. Spacey non-echoing values
                # (passphrases on generically-named keys) still surface below.
                # Unquoted .env values with spaces stay advisory — genuinely
                # ambiguous there.
                continue
            if a is None:
                a = _ASSIGNMENT_UNQUOTED.search(content) if _DOTENV_PATH.search(path) else None
            if a:
                # Generic credential-named assignments remain HIGH/advisory on every
                # path. Test/example/compose/.env.local are attacker-influenceable
                # locations, not proof that a value is harmless (CR-HARDENING 16).
                if (
                    _is_nonsecret_name(a.group("name"))
                    or _looks_nonsecret_value(a.group("value"), a.group("name"))
                ):
                    continue
                if _is_allowlisted(_window(content, a.start(), a.end())):
                    continue
                findings.append(_high(a.group("name"), a.group("value"), path, line))
    return findings

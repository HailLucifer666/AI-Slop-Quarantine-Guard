"""SQG010 (Actions half) — workflow refs that do not resolve, and privileged hygiene.

One PROVEN claim: `uses: owner/repo@ref` answered **404** at the GitHub API, so the
workflow references an action that does not exist at that ref. The witness is the API
URL and its answer; a third party can re-open it.

Everything else is HEURISTIC and advisory:
  * a `pull_request_target` workflow using a mutable ref (a tag or branch, not a
    40-hex commit SHA) — a supply-chain rewrite waiting to happen;
  * no top-level `permissions:` — GITHUB_TOKEN keeps its default write scope;
  * `actions/checkout` without `persist-credentials: false`.

Anything the analyzer cannot verify becomes a CoverageIssue, never a finding:
`${{ }}` dynamic refs, malformed YAML, a missing file body, or an API outage. A 403
rate-limit is UNKNOWN, not MISSING — the distinction is the whole rule.
"""

import re
from typing import Any, List, Mapping, Optional, Tuple

import yaml

from app.registries import Existence

from .base import Confidence, Evidence, Finding, Witness, report_coverage_issue

RULE_ID = "SQG010"

_WORKFLOW_PATH = re.compile(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", re.IGNORECASE)
_USES = re.compile(r"""^\s*(?:-\s*)?uses:\s*['"]?([^'"\s#]+)""")
_CHECKOUT = re.compile(r"""^\s*(?:-\s*)?uses:\s*['"]?actions/checkout@""")
_PRIVILEGED = re.compile(r"^\s*pull_request_target\s*:", re.MULTILINE)
_SHA = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)


def is_workflow_path(path: str) -> bool:
    return _WORKFLOW_PATH.search(path.replace("\\", "/")) is not None


def _split_uses(value: str) -> Optional[Tuple[str, str, str]]:
    """(owner, repo, ref) for a remote action ref; None for local/docker/malformed."""
    if value.startswith(("./", "docker://")):
        return None
    target, separator, ref = value.rpartition("@")
    if not separator or not target or not ref:
        return None
    parts = target.split("/")
    if len(parts) < 2 or not parts[0] or not parts[1]:
        return None
    return parts[0], parts[1], ref


def _finding(
    *,
    path: str,
    line: int,
    message: str,
    confidence: Confidence,
    snippet: str,
    witness: Optional[Witness] = None,
) -> Finding:
    return Finding(
        category="supply_chain",
        confidence=confidence,
        block_eligible=False,
        file_path=path,
        line_start=max(1, line),
        line_end=max(1, line),
        message=message,
        evidence=Evidence(snippet=snippet),
        tool="github:actions",
        rule_id=RULE_ID,
        # A parsed workflow is a structural substrate; the 404 is the witness. Without
        # the witness this stays HEURISTIC (the four hygiene checks have none).
        context_engine="ast_or_manifest_parser" if witness is not None else "",
        witness=witness,
        limitations=[] if witness is not None else ["heuristic, not a machine-checkable fact"],
    )


def _is_privileged(parsed: Mapping[Any, Any], content: str) -> bool:
    """True when the workflow can run with a write token AND repo secrets.

    Read from the parsed document, not a substring search: PyYAML maps an unquoted
    `on:` to the boolean key True, and the trigger may be a scalar, a list, or a map.
    The regex is only a fallback for a shape the parser left as a plain string.
    """
    trigger = parsed.get("on", parsed.get(True))
    if isinstance(trigger, str):
        return trigger == "pull_request_target"
    if isinstance(trigger, list):
        return "pull_request_target" in trigger
    if isinstance(trigger, Mapping):
        return "pull_request_target" in trigger
    return bool(_PRIVILEGED.search(content))


def _hygiene(
    path: str, content: str, parsed: Mapping[str, Any], added_lines: List[Tuple[int, str]]
) -> List[Finding]:
    findings: List[Finding] = []
    lines = content.splitlines()
    uses_lines = [
        (number, line) for number, line in enumerate(lines, 1) if _USES.match(line)
    ]
    if not uses_lines:
        return findings

    if "permissions" not in parsed:
        findings.append(_finding(
            path=path, line=1,
            message=(
                "workflow has no top-level 'permissions:' block, so GITHUB_TOKEN keeps "
                "its default write scope"
            ),
            confidence=Confidence.MEDIUM,
            snippet=lines[0] if lines else content[:120],
        ))

    privileged = _is_privileged(parsed, content)
    if privileged:
        for number, line in uses_lines:
            match = _USES.match(line)
            split = _split_uses(match.group(1)) if match else None
            if split is None:
                continue
            owner, repo, ref = split
            if _SHA.match(ref):
                continue
            findings.append(_finding(
                path=path, line=number,
                message=(
                    f"privileged workflow (pull_request_target) uses mutable ref "
                    f"'{ref}' for {owner}/{repo}; pin a full commit SHA"
                ),
                confidence=Confidence.HIGH,
                snippet=line.strip(),
            ))

    if any(_CHECKOUT.match(line) for _number, line in uses_lines):
        if "persist-credentials: false" not in content:
            checkout_line = next(
                number for number, line in uses_lines if _CHECKOUT.match(line)
            )
            findings.append(_finding(
                path=path, line=checkout_line,
                message=(
                    "actions/checkout persists GITHUB_TOKEN credentials in .git/config; "
                    "set 'persist-credentials: false'"
                ),
                confidence=Confidence.MEDIUM,
                snippet=lines[checkout_line - 1].strip() if checkout_line <= len(lines) else "",
            ))
    return findings


async def check_ci_supply_chain(diff: str, repo_context: dict) -> List[Finding]:
    """Verify action refs on added lines and disclose every unverifiable one."""
    raw_files = repo_context.get("files")
    files: Mapping[str, str] = raw_files if isinstance(raw_files, Mapping) else {}
    by_file = repo_context.get("added_by_file")
    if not isinstance(by_file, Mapping):
        return []
    verify = repo_context.get("verify_action_ref")
    findings: List[Finding] = []

    for path, added in by_file.items():
        if not is_workflow_path(str(path)):
            continue
        content = files.get(path)
        if content is None:
            report_coverage_issue(
                repo_context, "sqg010_no_content",
                f"{path}: workflow body unavailable, refs not verified", (str(path),),
            )
            continue
        try:
            parsed = yaml.safe_load(content)
        except yaml.YAMLError as exc:
            report_coverage_issue(
                repo_context, "sqg010_malformed_yaml",
                f"{path}: {str(exc)[:160]}", (str(path),),
            )
            continue
        if not isinstance(parsed, Mapping):
            report_coverage_issue(
                repo_context, "sqg010_malformed_yaml",
                f"{path}: top level is not a YAML mapping", (str(path),),
            )
            continue

        unverified = 0
        for number, line in added:
            match = _USES.match(line)
            if not match:
                continue
            value = match.group(1)
            if "${{" in value:
                report_coverage_issue(
                    repo_context, "sqg010_dynamic_ref",
                    f"{path}:{number}: dynamic ref '{value}' not verified", (str(path),),
                )
                continue
            split = _split_uses(value)
            if split is None:
                continue
            owner, repo, ref = split
            if verify is None:
                unverified += 1
                continue
            status = await verify(owner, repo, ref)
            if status is Existence.MISSING:
                findings.append(_finding(
                    path=str(path), line=int(number),
                    message=(
                        f"GitHub Action '{owner}/{repo}@{ref}' does not resolve (404): "
                        "the workflow references an action that does not exist there"
                    ),
                    confidence=Confidence.CERTAIN,
                    snippet=line.strip(),
                    witness=Witness(
                        kind="action_ref",
                        authority=f"https://api.github.com/repos/{owner}/{repo}/commits/{ref}",
                        observed="404",
                    ),
                ))
            elif status is Existence.UNKNOWN:
                unverified += 1
        if unverified:
            report_coverage_issue(
                repo_context, "sqg010_unverified_refs",
                f"{path}: {unverified} action ref(s) could not be verified", (str(path),),
            )
        findings += _hygiene(str(path), content, parsed, added)
    return findings

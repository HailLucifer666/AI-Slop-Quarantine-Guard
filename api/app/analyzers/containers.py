"""SQG010 (container half) — an image tag that a registry answers 404 for.

`FROM python:9.9` and `image: postgres:99` are claims that the tag exists. A zero-pull
manifest HEAD at Docker Hub answers EXISTS / MISSING (404) / UNKNOWN. Only MISSING is
PROVEN, and only for Docker Hub: it is the one registry with an anonymous token flow,
so any other registry is UNKNOWN and disclosed as a coverage gap. A `:latest` tag is a
HEURISTIC mutability warning, never a missing-ref claim.

Refused as unexamined, never a finding: `${VAR}` interpolation, `scratch`, a build
stage alias, and a digest-pinned `@sha256:` reference (immutable by construction).
"""

import re
from typing import List, Mapping, Optional, Tuple

import yaml

from app.registries import Existence

from .base import Confidence, Evidence, Finding, Witness, report_coverage_issue

RULE_ID = "SQG010"

_DOCKERFILE = re.compile(r"(^|/)(dockerfile(\.[^/]*)?|[^/]+\.dockerfile)$", re.IGNORECASE)
_COMPOSE = re.compile(
    r"(^|/)(docker-)?compose(\.[^/]*)?\.ya?ml$", re.IGNORECASE
)
_FROM = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s#]+)(?:\s+AS\s+([^\s#]+))?\s*$",
    re.IGNORECASE,
)
_IMAGE = re.compile(r"""^\s*image:\s*['"]?([^'"\s#]+)""")


def is_dockerfile(path: str) -> bool:
    return _DOCKERFILE.search(path.replace("\\", "/")) is not None


def is_compose(path: str) -> bool:
    return _COMPOSE.search(path.replace("\\", "/")) is not None


def parse_image(value: str) -> Optional[Tuple[str, str, str]]:
    """(registry, repository, tag), or None for a digest/variable/local reference."""
    if not value or "$" in value or "@sha256:" in value:
        return None
    parts = value.split("/")
    if not parts or not parts[0]:
        return None
    # A single component ("python:3.12") is never a registry: the colon is the tag.
    if len(parts) > 1 and (
        parts[0] == "localhost" or "." in parts[0] or ":" in parts[0]
    ):
        registry = parts[0]
        rest = "/".join(parts[1:])
    else:
        registry = "docker.io"
        rest = value
    if not rest:
        return None
    name, separator, tag = rest.rpartition(":")
    if not separator or "/" in tag:
        name, tag = rest, "latest"
    if not name or not tag:
        return None
    return registry, name, tag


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
        tool="registry:oci",
        rule_id=RULE_ID,
        context_engine="ast_or_manifest_parser" if witness is not None else "",
        witness=witness,
        limitations=[] if witness is not None else ["heuristic, not a machine-checkable fact"],
    )


def _stage_aliases(content: str) -> set:
    aliases = set()
    for line in content.splitlines():
        match = _FROM.match(line)
        if match and match.group(2):
            aliases.add(match.group(2).lower())
    return aliases


async def _verify(
    *,
    path: str,
    number: int,
    line: str,
    image: Tuple[str, str, str],
    verify,
    findings: List[Finding],
    counts: dict,
) -> None:
    registry, repository, tag = image
    if registry.lower() not in ("docker.io", "index.docker.io", "registry-1.docker.io"):
        counts["unsupported"] += 1
        return
    if tag == "latest":
        findings.append(_finding(
            path=path, line=number,
            message=f"image '{registry}/{repository}:latest' is a mutable tag; pin a version",
            confidence=Confidence.MEDIUM,
            snippet=line.strip(),
        ))
    if verify is None:
        counts["unverified"] += 1
        return
    status = await verify(registry, repository, tag)
    if status is Existence.MISSING:
        full = repository if "/" in repository else f"library/{repository}"
        findings.append(_finding(
            path=path, line=number,
            message=(
                f"container image '{repository}:{tag}' does not resolve (404): "
                "the tag does not exist in the registry"
            ),
            confidence=Confidence.CERTAIN,
            snippet=line.strip(),
            witness=Witness(
                kind="oci_ref",
                authority=f"https://registry-1.docker.io/v2/{full}/manifests/{tag}",
                observed="404",
            ),
        ))
    elif status is Existence.UNKNOWN:
        counts["unverified"] += 1


async def check_containers(diff: str, repo_context: dict) -> List[Finding]:
    """Verify image refs on added lines; disclose everything unverifiable."""
    raw_files = repo_context.get("files")
    files: Mapping[str, str] = raw_files if isinstance(raw_files, Mapping) else {}
    by_file = repo_context.get("added_by_file")
    if not isinstance(by_file, Mapping):
        return []
    verify = repo_context.get("verify_oci_tag")
    findings: List[Finding] = []

    for path in by_file:
        path = str(path)
        if not (is_dockerfile(path) or is_compose(path)):
            continue
        content = files.get(path)
        if content is None:
            report_coverage_issue(
                repo_context, "sqg010_no_content",
                f"{path}: body unavailable, image refs not verified", (path,),
            )
            continue
        if is_compose(path):
            try:
                if not isinstance(yaml.safe_load(content), Mapping):
                    raise yaml.YAMLError("top level is not a mapping")
            except yaml.YAMLError as exc:
                report_coverage_issue(
                    repo_context, "sqg010_malformed_yaml",
                    f"{path}: {str(exc)[:160]}", (path,),
                )
                continue

        aliases = _stage_aliases(content) if is_dockerfile(path) else set()
        added = by_file[path]
        counts = {"unverified": 0, "unsupported": 0}
        for number, line in added:
            match = _FROM.match(line) if is_dockerfile(path) else _IMAGE.match(line)
            if not match:
                continue
            value = match.group(1)
            if value.lower() in aliases or value.lower() == "scratch":
                continue
            image = parse_image(value)
            if image is None:
                if "$" in value:
                    report_coverage_issue(
                        repo_context, "sqg010_dynamic_image",
                        f"{path}:{number}: interpolated image '{value}' not verified", (path,),
                    )
                continue
            await _verify(
                path=path, number=number, line=line, image=image, verify=verify,
                findings=findings, counts=counts,
            )
        if counts["unverified"]:
            report_coverage_issue(
                repo_context, "sqg010_unverified_images",
                f"{path}: {counts['unverified']} image tag(s) could not be verified", (path,),
            )
        if counts["unsupported"]:
            report_coverage_issue(
                repo_context, "sqg010_unsupported_registry",
                f"{path}: {counts['unsupported']} image(s) in a registry this check "
                "cannot query", (path,),
            )
    return findings

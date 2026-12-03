"""SQG010 container half: a tag the registry 404s is PROVEN; :latest is a warning.

Sabotage probes (run 2026-12-03):
  (a) treat UNKNOWN as MISSING -> test_an_unverifiable_image_is_not_a_finding RED;
  (b) drop the `@sha256:` skip -> test_a_digest_pinned_image_is_skipped RED;
  (c) verify stage-alias names as registries -> test_a_stage_alias_is_skipped RED.
"""

from typing import Optional

import pytest

from app.analyzers.base import (
    Confidence,
    VerificationTier,
    finalize,
)
from app.analyzers.containers import check_containers, parse_image
from app.registries import Existence


def _ctx(files: dict, status: Existence = Existence.EXISTS, *, verify=None) -> dict:
    issues: list = []

    async def default_verify(_registry, _repository, _tag,
                              _client: Optional[object] = None) -> Existence:
        return status

    return {
        "files": files,
        "added_by_file": {
            path: list(enumerate(content.splitlines(), 1))
            for path, content in files.items()
        },
        "verify_oci_tag": verify if verify is not None else default_verify,
        "coverage_issues": issues,
        "_issues": issues,
    }


@pytest.mark.asyncio
async def test_a_missing_image_tag_is_proven_with_a_404_witness():
    files = {"Dockerfile": "FROM python:9.9\nRUN echo hi\n"}
    findings = finalize(await check_containers("", _ctx(files, Existence.MISSING)))
    assert len(findings) == 1
    f = findings[0]
    assert f.confidence is Confidence.CERTAIN
    assert f.tier is VerificationTier.PROVEN
    assert f.witness is not None and f.witness.kind == "oci_ref"
    assert f.witness.observed == "404"
    assert "manifests/9.9" in f.witness.authority
    assert f.block_eligible is False


@pytest.mark.asyncio
async def test_an_existing_image_tag_is_silent():
    files = {"Dockerfile": "FROM python:3.12-slim\n"}
    assert await check_containers("", _ctx(files, Existence.EXISTS)) == []


@pytest.mark.asyncio
async def test_an_unverifiable_image_is_not_a_finding():
    files = {"Dockerfile": "FROM python:3.12\n"}
    ctx = _ctx(files, Existence.UNKNOWN)
    assert await check_containers("", ctx) == []
    assert "sqg010_unverified_images" in {i.code for i in ctx["_issues"]}


@pytest.mark.asyncio
async def test_a_digest_pinned_image_is_skipped():
    digest = "a" * 64
    files = {"Dockerfile": f"FROM python@sha256:{digest}\n"}
    assert await check_containers("", _ctx(files, Existence.MISSING)) == []


@pytest.mark.asyncio
async def test_a_stage_alias_is_skipped():
    files = {"Dockerfile": (
        "FROM python:3.12 AS base\n"
        "RUN echo build\n"
        "FROM base AS final\n"
    )}
    findings = await check_containers("", _ctx(files, Existence.MISSING))
    assert len(findings) == 1, [f.file_path for f in findings]
    assert "python" in findings[0].message


@pytest.mark.asyncio
async def test_an_interpolated_image_is_unexamined():
    files = {"Dockerfile": "FROM ${BASE_IMAGE}\n"}
    ctx = _ctx(files, Existence.MISSING)
    assert await check_containers("", ctx) == []
    assert "sqg010_dynamic_image" in {i.code for i in ctx["_issues"]}


@pytest.mark.asyncio
async def test_a_compose_image_is_verified():
    files = {"docker-compose.yml": "services:\n  db:\n    image: postgres:99\n"}
    findings = await check_containers("", _ctx(files, Existence.MISSING))
    assert len(findings) == 1
    assert findings[0].witness is not None
    assert "library/postgres" in findings[0].witness.authority


@pytest.mark.asyncio
async def test_latest_is_heuristic_not_a_missing_ref():
    files = {"Dockerfile": "FROM python:latest\n"}
    findings = await check_containers("", _ctx(files, Existence.EXISTS))
    assert len(findings) == 1
    assert findings[0].confidence is Confidence.MEDIUM
    assert "mutable" in findings[0].message


@pytest.mark.asyncio
async def test_an_unsupported_registry_is_disclosed_not_verified():
    files = {"Dockerfile": "FROM ghcr.io/org/app:1.2.3\n"}
    ctx = _ctx(files, Existence.MISSING)
    assert await check_containers("", ctx) == [], (
        "a registry we cannot query is UNKNOWN, never a PROVEN 404"
    )
    assert "sqg010_unsupported_registry" in {i.code for i in ctx["_issues"]}


@pytest.mark.asyncio
async def test_malformed_compose_is_unexamined():
    files = {"docker-compose.yml": "services: [unclosed\n"}
    ctx = _ctx(files, Existence.MISSING)
    assert await check_containers("", ctx) == []
    assert "sqg010_malformed_yaml" in {i.code for i in ctx["_issues"]}


@pytest.mark.parametrize("value, expected", [
    ("python:3.12", ("docker.io", "python", "3.12")),
    ("python", ("docker.io", "python", "latest")),
    ("bitnami/redis:7", ("docker.io", "bitnami/redis", "7")),
    ("localhost:5000/app:1", ("localhost:5000", "app", "1")),
    ("ghcr.io/org/app@sha256:" + "a" * 64, None),
    ("${BASE}:1", None),
])
def test_image_reference_parsing(value, expected):
    assert parse_image(value) == expected

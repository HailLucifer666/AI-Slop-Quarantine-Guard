"""Phase 2 parser-outcome regressions (CR-HARDENING finding 6).

A recognized dependency file that cannot be parsed is not evidence that it
contains no dependencies. These tests pin the post-fix contract: malformed or
schema-unrecognized inputs carry an explicit parse error, while a valid empty
schema and a non-dependency file remain conclusive.

Mutation probes, both run 2026-11-29 and red before restore:
(a) ``_parse_error()`` forced to return an empty ManifestPins -> the malformed
    package-lock/Cargo/schema tests and the census parse-failure test failed;
(b) ``plan_rule()``'s ``failed_files`` forced to ``[]`` -> the lockfile,
    package.json and pyproject PARTIAL assertions failed.
"""

from app.coverage import PARTIAL, plan_rule, take_census
from app.manifests import extract_pinned_lockfile, parse_pins


def test_malformed_package_lock_reports_parse_error():
    result = extract_pinned_lockfile("package-lock.json", "{ not json")
    assert result.pins == []
    assert result.unresolved >= 1
    assert result.parse_error


def test_malformed_cargo_lock_reports_parse_error():
    result = extract_pinned_lockfile("Cargo.lock", "= = =")
    assert result.pins == []
    assert result.unresolved >= 1
    assert result.parse_error


def test_unrecognized_package_lock_schema_reports_parse_error():
    result = extract_pinned_lockfile("package-lock.json", '{"hello": "world"}')
    assert result.pins == []
    assert result.unresolved >= 1
    assert result.parse_error


def test_empty_recognized_lockfile_is_not_a_valid_empty_schema():
    result = extract_pinned_lockfile("package-lock.json", "")
    assert result.pins == []
    assert result.unresolved >= 1
    assert result.parse_error


def test_valid_empty_package_lock_is_conclusive():
    result = extract_pinned_lockfile(
        "package-lock.json", '{"lockfileVersion": 3, "packages": {}}'
    )
    assert result.pins == []
    assert result.unresolved == 0
    assert result.parse_error is None


def test_non_dependency_file_is_inert_not_a_parse_failure():
    result = extract_pinned_lockfile("notes.txt", "not a lockfile")
    assert result.pins == []
    assert result.unresolved == 0
    assert result.parse_error is None


def test_malformed_versioned_manifest_reports_parse_error():
    result = parse_pins("pom.xml", "<project><dependencies>")
    assert result.pins == []
    assert result.unresolved >= 1
    assert result.parse_error


def test_census_and_coverage_carry_a_malformed_lockfile_as_partial():
    files = {"package-lock.json": "{ not json"}
    census = take_census(files)
    assert "package-lock.json" in census.parse_failures
    coverage = plan_rule("SQG004", census)
    assert coverage.status == PARTIAL
    assert "parse" in coverage.detail.lower()


def test_malformed_package_json_marks_the_name_rule_partial():
    census = take_census({"package.json": "{ not json"})
    assert "package.json" in census.parse_failures
    coverage = plan_rule("SQG001", census)
    assert coverage.status == PARTIAL
    assert any("package.json" in item for item in coverage.not_covered)


def test_malformed_pyproject_marks_the_name_rule_partial():
    census = take_census({"pyproject.toml": "[project\nname = 'x'"})
    coverage = plan_rule("SQG001", census)
    assert coverage.status == PARTIAL


def test_census_does_not_mark_a_valid_empty_lockfile_as_failed():
    files = {"package-lock.json": '{"lockfileVersion": 3, "packages": {}}'}
    census = take_census(files)
    assert census.parse_failures == {}
    assert "npm" not in census.range_ecosystems

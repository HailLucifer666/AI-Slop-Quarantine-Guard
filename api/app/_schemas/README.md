# Vendored schema

`sarif-2.1.0.json` is the OASIS Static Analysis Results Format 2.1.0 JSON Schema,
retrieved unmodified on **2026-12-03** from:

<https://docs.oasis-open.org/sarif/sarif/v2.1.0/cs01/schemas/sarif-schema-2.1.0.json>

It exists so `tests/test_sarif.py` validates our exporter against the specification
rather than against a shape we wrote ourselves. Do not edit it; replace it wholesale
with a newer published revision and update the date above.

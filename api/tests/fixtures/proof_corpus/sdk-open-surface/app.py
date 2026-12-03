"""REFUSAL CASE: `open_sdk/__init__.py` wildcard-imports, so its namespace is open.

`MadeUpName` really is absent from the wheel's source, and that still proves nothing:
the module can define any name at runtime. The rule must not accuse here — it must
disclose a coverage issue. A detector that only checks "is the name in the extracted
surface" gets exactly this case wrong, and it is the difference between a tool you can
trust on a big repository and one you cannot.
"""

from open_sdk import MadeUpName


def use():
    return MadeUpName()

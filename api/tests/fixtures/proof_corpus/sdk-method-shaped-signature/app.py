"""REFUSAL CASE — the fourteen-call false positive the Gate G3 re-run found.

`SpecialForm` is recorded in the pinned surface as a MODULE-LEVEL callable whose first
parameter is `self`. That cannot be a module function: the extractor captured a method or
a metaclass hook, so the signature in the surface is not the signature at this call site.

The real case was `TypedDict("Name", {...}, total=False)` in openai-python, where the
metaclass `__call__` accepts `total`. Judging against the captured signature reported
fourteen valid calls as TypeErrors.

A module-level call cannot have `self` bound by anyone, so this call is not valid Python
either — and that is exactly the point: the RULE must not say so. Its signature is
unknown, and "unknown" must be disclosed as a coverage gap, never asserted as absence.
"""

from demo_sdk import SpecialForm


def build():
    return SpecialForm("Thing", {}, total=False)

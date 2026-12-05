"""A module-level callable recorded with `self` first — the G3 extraction artefact.

`typing_extensions.TypedDict` is surfaced this way: a module-level name whose recorded
first parameter is `self`, because the extractor captured a metaclass hook rather than
the callable the caller invokes (`TypedDict("Name", {...}, total=False)` goes through the
metaclass `__call__`, which takes `total`).

A module-level function cannot take `self`. When the surface says it does, the signature
describes a different object than the call site, so SQG011 must refuse rather than judge
its keywords. This file reproduces the shape faithfully and nothing else.
"""


def SpecialForm(self, args):
    return args

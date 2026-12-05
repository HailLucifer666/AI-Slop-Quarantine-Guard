"""MUTATION of `renamed-local-symbol`: the import names what the module declares."""

from pkg.helpers import new_name


def run(value):
    return new_name(value)

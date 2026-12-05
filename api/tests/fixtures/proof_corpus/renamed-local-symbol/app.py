"""An AI edit renamed `new_name` to `old_name` nowhere but here.

Importing this module raises ImportError, so a test suite that imports `app` may not
even collect. Both sides are in the ingested set, which is what makes the claim
possible at all: the rule refuses when the imported module is missing from the scan.
"""

from pkg.helpers import old_name


def run(value):
    return old_name(value)

"""A plain module-level factory called with a keyword it does not declare.

This is the positive control for the method-shaped refusal next door: `make_client` is
an ordinary `def` with `api_key` and `timeout`, and an invented keyword must still be
reported. Without this fixture, refusing every function call would look like a fix.
"""

from demo_sdk import make_client


def build():
    return make_client(api_key="sk-test", max_output_tokens=512)

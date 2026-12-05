"""MUTATION of `sdk-invented-ctor-kwarg`: the kwarg is a real one, so silence.

`max_output_tokens` became `timeout`, which the constructor declares. Identical
otherwise — the only difference is the fact.
"""

from demo_sdk import Client


def build():
    return Client(api_key="sk-test", timeout=512)

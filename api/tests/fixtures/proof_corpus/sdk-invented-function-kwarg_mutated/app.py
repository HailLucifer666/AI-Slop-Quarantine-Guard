"""MUTATION of `sdk-invented-function-kwarg`: a declared keyword, so silence."""

from demo_sdk import make_client


def build():
    return make_client(api_key="sk-test", timeout=512)

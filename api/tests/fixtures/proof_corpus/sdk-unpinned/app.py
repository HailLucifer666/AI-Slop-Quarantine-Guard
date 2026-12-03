"""REFUSAL CASE: a version RANGE means the installed release is unknown.

`FakeClient` is absent from 1.0.0, and `>=1.0.0` does not say 1.0.0 is installed. A
name missing from one release says nothing about the release the user actually runs, so
absence from a surface that is not the installed surface is not a defect.
"""

from demo_sdk import FakeClient


def build():
    return FakeClient(api_key="sk-test")

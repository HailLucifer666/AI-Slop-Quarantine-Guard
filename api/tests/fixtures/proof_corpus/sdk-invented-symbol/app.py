"""The defect SQG011 exists for: `demo_sdk` declares `Client`, not `FakeClient`.

The pinned version is exact, the module's namespace is closed, and the wheel source is
committed under tests/fixtures/wheels, so absence here is a proven fact rather than an
inference from a surface we could not read.
"""

from demo_sdk import FakeClient


def build() -> "FakeClient":
    return FakeClient(api_key="sk-test")

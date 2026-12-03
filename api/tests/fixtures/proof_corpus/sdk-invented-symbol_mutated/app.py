"""MUTATION of `sdk-invented-symbol`: the fact flips, so the finding must disappear.

`FakeClient` became `Client`, which the pinned wheel DOES declare. Every other line is
byte-identical to the positive fixture. A rule that keys off the fixture's shape, the
file name, or the presence of an import rather than off the symbol's absence fires here
too — and this variant is the control that catches it.
"""

from demo_sdk import Client


def build() -> "Client":
    return Client(api_key="sk-test")

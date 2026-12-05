"""REFUSAL CASE: `broken_sdk.sub` exists in the wheel but does not parse.

`Thing` is absent from the module we could read, and the module we needed could not be
read. "I could not read it" is never "it is not there", so the only honest output is a
coverage issue naming the unreadable member.
"""

from broken_sdk.sub import Thing


def use():
    return Thing()

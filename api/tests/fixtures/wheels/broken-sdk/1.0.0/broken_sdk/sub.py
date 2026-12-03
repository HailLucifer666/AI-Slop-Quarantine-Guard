"""This module is deliberately unparseable.

The syntax error below is the point: SQG011 must treat `broken_sdk.sub` as unreadable
rather than as a module that declares nothing. If you fix it, the fixture loses the
case it exists for.
"""


def (:

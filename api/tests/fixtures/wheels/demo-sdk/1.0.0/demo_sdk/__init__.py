"""A synthetic SDK, committed as source so SQG011's surface is reviewable.

This is fixture data, not a vendored dependency: `demo-sdk` does not exist on PyPI.
It mirrors the shape of a real SDK closely enough to judge keyword arguments —
a constructor with two accepted keywords, a class attribute holding a sub-API, and a
method with its own keyword set — which is all SQG011 reads a wheel for.
"""

from .client import Client
from .messages import Messages
from .models import Message

__all__ = ["Client", "Message", "Messages"]

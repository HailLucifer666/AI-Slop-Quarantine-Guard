"""A synthetic SDK, committed as source so SQG011's surface is reviewable.

This is fixture data, not a vendored dependency: `demo-sdk` does not exist on PyPI.
It mirrors the shape of a real SDK closely enough to judge keyword arguments —
a constructor with two accepted keywords, a class attribute holding a sub-API, a method
with its own keyword set, a module-level factory (the function-kwarg path), and one
deliberately method-shaped record (the extraction artefact G3 found on 2026-12-04).
"""

from .api import make_client
from .client import Client
from .forms import SpecialForm
from .messages import Messages
from .models import Message

__all__ = ["Client", "Message", "Messages", "SpecialForm", "make_client"]

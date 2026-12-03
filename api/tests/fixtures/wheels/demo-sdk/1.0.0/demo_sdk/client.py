"""The client. `max_tokens` is the real keyword; `max_output_tokens` is not.

A model that invents `max_output_tokens=` is the exact defect SQG011 exists to catch,
which is why the real SDK accepts `max_tokens` here and nothing else.
"""

from .messages import Messages
from .models import Message


class Client:
    messages: Messages

    def __init__(self, *, api_key: str = "", timeout: float = 60.0) -> None:
        self.api_key = api_key
        self.timeout = timeout
        self.messages = Messages(self)

    def complete(self, *, prompt: str, max_tokens: int = 1024) -> Message:
        return Message(text=prompt[:max_tokens])

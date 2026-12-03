"""A one-level sub-API, so `client.messages.create(...)` has a method signature."""


class Messages:
    def __init__(self, client) -> None:
        self._client = client

    def create(self, *, model: str, max_tokens: int = 256, temperature: float = 1.0):
        return {"model": model, "max_tokens": max_tokens, "temperature": temperature}

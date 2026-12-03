"""`max_output_tokens` is not a keyword of `demo_sdk.Client`.

The pinned wheel's constructor takes `api_key` and `timeout` only; the real keyword for
a token ceiling is `max_tokens`, on `complete`. This is the second half of the AI-code
failure SQG011 targets: a plausible argument name that raises TypeError at runtime.
"""

from demo_sdk import Client


def build():
    return Client(api_key="sk-test", max_output_tokens=512)

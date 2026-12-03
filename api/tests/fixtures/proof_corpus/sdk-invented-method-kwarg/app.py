"""An invented keyword on a nested METHOD: `client.messages.create`.

The callee resolves through a module attribute (`messages`, annotated on the class to
`Messages`), which is the resolution path a simpler detector gets wrong: it either
refuses every attribute call or judges it against the wrong signature. `create` takes
`model`, `max_tokens` and `temperature`.
"""

from demo_sdk import Client

client = Client(api_key="sk-test")


def ask():
    return client.messages.create(model="demo", max_output_tokens=512)

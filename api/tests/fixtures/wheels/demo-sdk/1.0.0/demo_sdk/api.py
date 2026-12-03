"""An ordinary module-level factory, so SQG011's function-kwarg path has a control.

Without a positive case for a plain `def`, a rule that refused every function call
would pass the method-shaped fixture and prove nothing.
"""


def make_client(*, api_key: str, timeout: float = 30.0):
    return {"api_key": api_key, "timeout": timeout}

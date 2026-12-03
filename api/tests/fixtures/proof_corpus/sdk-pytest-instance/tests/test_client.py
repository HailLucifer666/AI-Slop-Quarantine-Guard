"""REFUSAL CASE: the 29-false-positive shape Gate G3 found on a real repository.

`sdk` is annotated `Client`, so it is an INSTANCE. Calling it goes through `__call__`,
which `Client` does not define — so there is no signature to judge, and inventing the
constructor as the callee turns a working pytest fixture into a false accusation.

Before the fix (2026-12-03) this exact shape was judged against `Client.__init__`, and
`max_output_tokens` "was not a keyword of Client". It is not a keyword of `__call__`
either, because there is no `__call__`. The rule must say nothing.
"""

from demo_sdk import Client


def test_calls_the_injected_client(sdk: Client):
    result = sdk(prompt="hello", max_output_tokens=5)
    assert result is not None

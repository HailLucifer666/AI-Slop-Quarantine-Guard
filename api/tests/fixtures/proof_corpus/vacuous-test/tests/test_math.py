"""Two tests that must NOT be flagged, and one that must.

`test_delegates_to_a_local_helper` calls a helper defined in this same file. That helper
may assert on the test's behalf, so the rule refuses rather than guessing — the ordinary
`def test_x(): run_scenario()` pattern. `test_asserts_a_real_value` asserts normally.

Only `test_calls_code_without_asserting` calls code and checks nothing: `print` is an
external call, so the "passes whatever the code does" branch is reached.
"""


def helper_asserts():
    assert add(1, 2) == 3


def add(a, b):
    return a + b


def test_calls_code_without_asserting():
    print("smoke")


def test_delegates_to_a_local_helper():
    helper_asserts()


def test_asserts_a_real_value():
    assert add(2, 2) == 4

"""A silent handler that must be flagged, and a logging one that must not.

`swallow` is the shape that makes a failure invisible: the bare `except:` catches
KeyboardInterrupt and SystemExit too, and the handler then discards the reason entirely.

`log_it` catches a named class and logs with a traceback. That is a deliberate decision
by whoever wrote it, so the rule says nothing — only a handler whose ENTIRE body does
nothing is a claim.
"""

import logging

log = logging.getLogger(__name__)


def swallow(path):
    try:
        return open(path).read()
    except:
        pass


def log_it(path):
    try:
        return open(path).read()
    except OSError:
        log.warning("could not read %s", path, exc_info=True)
        return ""

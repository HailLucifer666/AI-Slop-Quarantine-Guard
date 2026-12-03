"""Console entry point for `sqg-hook` — sets the CLI marker, then runs the wrapper.

Same reason as ``app.cli_entry``: ``app.config`` builds its Settings singleton at
import, and outside development that singleton refuses a process without real server
secrets. A pre-commit hook is not a server. The flag is set here, before the hook (and
therefore the CLI) is imported, so importing ``app.hook`` itself has no side effect.
"""

import os

os.environ.setdefault("SQG_CLI", "1")

from app.hook import main  # noqa: E402  (must run after SQG_CLI is set)

__all__ = ["main"]

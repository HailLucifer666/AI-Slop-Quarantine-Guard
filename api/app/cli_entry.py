"""Console entry point for `sqg` — declares "this process is the local CLI".

`app.config` builds its Settings singleton at import, and outside development that
singleton refuses to exist without a real webhook secret and API key. That guard is
correct for the API and the worker, which accept webhooks and serve scans. The CLI
does neither, so this wrapper sets ``SQG_CLI=1`` *before* app.config is imported and
only then imports the command line.

Keeping this out of ``app/cli.py`` is deliberate: importing the CLI from inside a
server process must not be able to flip the mode, because the wrapper — not the
module — is what the installed console script runs.
"""

import os

os.environ.setdefault("SQG_CLI", "1")

from app.cli import main  # noqa: E402  (must run after SQG_CLI is set)

__all__ = ["main"]

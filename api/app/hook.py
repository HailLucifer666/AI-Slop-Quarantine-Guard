"""`sqg-hook` — the pre-commit wrapper, which reports but never blocks.

`sqg pr`'s exit contract is a CI contract: 1 means FLAGGED, which pre-commit treats
as a failed commit. A hook that reds every commit touching a TODO, a deletion, or an
asset is a hook people delete (independent review, 2026-12-03). So the wrapper maps:

    sqg exit 0 / 1 / 2  ->  0   (findings printed; the commit proceeds)
    sqg exit 3          ->  3   (the tool itself failed; do not let the commit pass)

Blocking is available deliberately: pass `--profile strict_ci` (and a measured
ledger) as hook `args` if you want it.

This module has NO import side effects. The SQG_CLI marker is set by
``app.hook_entry`` (the installed console script), mirroring ``app.cli_entry``: doing
it here made importing the hook in a test process set the variable for every later
test, which silently disabled the production-secret validators.
"""

import sys
from typing import List, Optional

from app.cli import EXIT_OPERATIONAL, main as cli_main


def main(argv: Optional[List[str]] = None) -> int:
    args = list(argv if argv is not None else sys.argv[1:])
    code = cli_main(["pr", "--staged", *args])
    return EXIT_OPERATIONAL if code == EXIT_OPERATIONAL else 0


if __name__ == "__main__":
    sys.exit(main())

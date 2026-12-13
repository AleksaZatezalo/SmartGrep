"""``python -m smartgrep``: the same command line as the ``smartgrep`` script."""

import sys

from .cli import main

sys.exit(main())

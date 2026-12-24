"""Module entrypoint for `python3 -m cog4_gates`."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())

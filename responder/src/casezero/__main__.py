"""Allow ``python -m casezero`` and serve as the PyInstaller entry point."""

import multiprocessing

from casezero.cli import main

if __name__ == "__main__":
    # Worker processes (parallel parsing, sweeps) start by importing this module: only the parent runs the CLI.
    multiprocessing.freeze_support()
    raise SystemExit(main())

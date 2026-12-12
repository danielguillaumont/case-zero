"""Allow ``python -m casezero`` and serve as the PyInstaller entry point."""

from casezero.cli import main

raise SystemExit(main())

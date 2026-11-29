"""PyInstaller entry script.

PyInstaller needs a plain script rather than a package's __main__.py, which it
would run without its package context. It is used by packaging/seal.spec;
build from the project root with:

    pyinstaller --noconfirm packaging/seal.spec

The bundle behaves like the `seal` command: with no command (or just a file)
it opens the app, and `Seal encrypt …`, `Seal info …` and the other commands
run in the terminal.
"""

import sys

from seal.cli import main

if __name__ == "__main__":
    sys.exit(main())

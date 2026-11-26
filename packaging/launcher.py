"""PyInstaller entry script.

PyInstaller needs a plain script rather than a package's __main__.py, which it
would run without its package context. It is used by packaging/seal.spec;
build from the project root with:

    pyinstaller --noconfirm packaging/seal.spec
"""

from seal.gui.app import main

if __name__ == "__main__":
    main()

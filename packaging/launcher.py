"""PyInstaller entry script.

PyInstaller needs a plain script rather than a package's __main__.py, which it
would run without its package context. Build from the project root with:

    pyinstaller --noconfirm --windowed --name Seal \
        --collect-data customtkinter packaging/launcher.py
"""

from seal.gui.app import main

if __name__ == "__main__":
    main()

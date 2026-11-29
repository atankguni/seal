# PyInstaller build configuration for Seal.
#
# Build from the project root (with the dev extra installed):
#
#     pyinstaller --noconfirm packaging/seal.spec
#
# Output: dist/Seal.app (macOS), dist/Seal/Seal.exe + seal-cli.exe (Windows), dist/Seal/Seal (Linux).
# Every one also runs the command-line commands: `Seal encrypt FILE`, `Seal info FILE`, ...
# Build on each OS you want to ship to; PyInstaller does not cross-compile.
# tkinterdnd2 ships its own PyInstaller hook, which bundles the tkdnd library.

import re
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files

ROOT = Path(SPECPATH).parent  # noqa: F821 (SPECPATH is provided by PyInstaller)
VERSION = re.search(
    r'__version__ = "([^"]+)"', (ROOT / "src" / "seal" / "__init__.py").read_text()
).group(1)

# Reverse-DNS identifiers. Replace "com.example" with a domain you control
# before distributing: macOS uses these to tell apps and file types apart.
BUNDLE_ID = "com.example.seal"
SEAL_FILE_TYPE = "com.example.seal.encrypted"

a = Analysis(  # noqa: F821
    [str(ROOT / "packaging" / "launcher.py")],
    pathex=[str(ROOT / "src")],
    datas=collect_data_files("customtkinter") + collect_data_files("seal"),
    excludes=["pytest", "mypy", "ruff", "PIL"],
)
pyz = PYZ(a.pure)  # noqa: F821

exe = EXE(  # noqa: F821
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="Seal",
    console=False,
    icon=str(ROOT / "src" / "seal" / "assets" / "icon.ico"),
)
executables = [exe]
if sys.platform == "win32":
    # A windowed .exe has no console, so commands run from a terminal
    # (`Seal encrypt …`) could print nothing and read no password. Ship a
    # console twin for the command line; it shares all the bundled files.
    executables.append(
        EXE(  # noqa: F821
            pyz,
            a.scripts,
            [],
            exclude_binaries=True,
            name="seal-cli",
            console=True,
            icon=str(ROOT / "src" / "seal" / "assets" / "icon.ico"),
        )
    )
coll = COLLECT(*executables, a.binaries, a.datas, name="Seal")  # noqa: F821

if sys.platform == "darwin":
    app = BUNDLE(  # noqa: F821
        coll,
        name="Seal.app",
        icon=str(ROOT / "packaging" / "icons" / "Seal.icns"),
        bundle_identifier=BUNDLE_ID,
        version=VERSION,
        info_plist={
            "CFBundleShortVersionString": VERSION,
            "NSHighResolutionCapable": True,
            # macOS's malloc keeps large freed blocks for reuse. Without this,
            # the 256 MiB Argon2id needs stays held by the app after the first
            # operation (about 270 MB instead of 15 MB); with it, it's handed
            # back to the system right away, at no cost in speed.
            "LSEnvironment": {"MallocLargeCache": "0"},
            # Declare the .seal file type...
            "UTExportedTypeDeclarations": [
                {
                    "UTTypeIdentifier": SEAL_FILE_TYPE,
                    "UTTypeDescription": "Seal Encrypted File",
                    "UTTypeConformsTo": ["public.data"],
                    "UTTypeIconFile": "Seal.icns",
                    "UTTypeTagSpecification": {"public.filename-extension": ["seal"]},
                }
            ],
            "CFBundleDocumentTypes": [
                # ...make Seal its default app (double-click opens Seal in Decrypt mode)...
                {
                    "CFBundleTypeName": "Seal Encrypted File",
                    "CFBundleTypeRole": "Editor",
                    "LSHandlerRank": "Owner",
                    "LSItemContentTypes": [SEAL_FILE_TYPE],
                    "CFBundleTypeIconFile": "Seal.icns",
                },
                # ...and offer Seal in "Open With" for any other file (to encrypt it).
                {
                    "CFBundleTypeName": "Any File",
                    "CFBundleTypeRole": "Viewer",
                    "LSHandlerRank": "Alternate",
                    "LSItemContentTypes": ["public.data"],
                },
            ],
        },
    )

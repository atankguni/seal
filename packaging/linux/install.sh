#!/bin/sh
# Register Seal with the Linux desktop for the current user: app menu entry,
# icon, and the .seal file type (double-click opens Seal).
# Requires `seal` on PATH (e.g. `pip install --user .` or a symlink to the build).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DATA=${XDG_DATA_HOME:-$HOME/.local/share}

install -Dm644 "$HERE/seal.desktop" "$DATA/applications/seal.desktop"
install -Dm644 "$HERE/../icons/seal.png" "$DATA/icons/hicolor/1024x1024/apps/seal.png"
xdg-mime install --mode user "$HERE/seal-mime.xml"
xdg-mime default seal.desktop application/x-seal
update-desktop-database "$DATA/applications" 2>/dev/null || true
gtk-update-icon-cache -f -t "$DATA/icons/hicolor" 2>/dev/null || true
echo "Seal registered. You may need to log out and back in for the icon to appear."

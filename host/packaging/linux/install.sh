#!/bin/sh
# Puts the app in ~/.local, for this user only.  Run it again from a newer version to update.
#   ./install.sh            install or update
#   ./install.sh remove     take the app away.  Keys, passwords and settings stay in ~/.local/share/allodial-key
set -eu
from="$(dirname "$(readlink -f "$0")")"
data="${XDG_DATA_HOME:-$HOME/.local/share}"
to="$HOME/.local/lib/allodial-key"
bin="$HOME/.local/bin/allodial-key"
entry="$data/applications/allodial-key.desktop"
icon="$data/icons/hicolor/scalable/apps/allodial-key.svg"

if [ "${1:-}" = remove ]; then
    rm -rf "$to"
    rm -f "$bin" "$entry" "$icon"
    echo "Removed. Keys, passwords and settings are still in $data/allodial-key."
    exit 0
fi
[ "$from" != "$to" ] || { echo 'Run this from the folder that was unpacked.' >&2; exit 1; }

python=/usr/bin/python3
[ -x "$python" ] || python="$(command -v python3)" || { echo 'Python 3 is missing. Install python3 first.' >&2; exit 1; }
"$python" -I -c 'import sys, ssl, ctypes; sys.exit(sys.version_info < (3, 10))' 2>/dev/null ||
    { echo 'This needs Python 3.10 or newer, with OpenSSL.' >&2; exit 1; }

# beside the old one first, so that an update that fails leaves the old one working
mkdir -p "$HOME/.local/lib" "$HOME/.local/bin" "$(dirname "$entry")" "$(dirname "$icon")"
rm -rf "$to.new" "$to.old"
cp -r "$from" "$to.new"
[ ! -e "$to" ] || mv "$to" "$to.old"
mv "$to.new" "$to"
rm -rf "$to.old"
ln -sf "$to/allodial-key" "$bin"
cp "$to/allodial-key.svg" "$icon"
sed "s|^Exec=.*|Exec=\"$to/allodial-key\"|" "$to/allodial-key.desktop" > "$entry"

echo "Installed version $(cat "$to/VERSION"). It is in the applications menu as Allodial Key."
if [ "${XDG_SESSION_TYPE:-}" = x11 ] && ! /sbin/ldconfig -p 2>/dev/null | grep -q libxcb-cursor; then
    echo 'It also needs a small library, called libxcb-cursor0 or xcb-util-cursor.'
fi

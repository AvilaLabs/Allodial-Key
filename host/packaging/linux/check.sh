#!/usr/bin/env bash
# check.sh PACKAGE.tar.xz: install it for a user who has nothing yet, start it, run the window's tests against the
# installed files, and take it away again.  QT is a folder with the same Qt whole: the tests need its test module, which
# the package leaves out.  Changes nothing outside a folder of its own.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PACKAGE="$(readlink -f "$1")"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export HOME="$WORK/a home"      # a space in it, as some have
unset XDG_DATA_HOME XDG_CONFIG_HOME XDG_CACHE_HOME PYTHONPATH
export LANG=C.UTF-8 QT_QPA_PLATFORM=offscreen
mkdir -p "$HOME" "$WORK/unpacked" "$WORK/empty"
tar -C "$WORK/unpacked" -xf "$PACKAGE"
cd "$WORK/empty"

"$WORK"/unpacked/*/install.sh
"$WORK"/unpacked/*/install.sh       # and over itself, as an update does
APP="$HOME/.local/lib/allodial-key"
mkdir -p "$HOME/.local/share/allodial-key"
echo kept > "$HOME/.local/share/allodial-key/kept"

code=0
timeout 10 "$HOME/.local/bin/allodial-key" --store files > "$WORK/said" 2>&1 || code=$?
[ $code = 124 ] && [ ! -s "$WORK/said" ] || { echo "it ended with $code and said:"; cat "$WORK/said"; exit 1; }
[ -z "$(find "$APP" -name __pycache__)" ] || { echo 'it wrote into its own folder'; exit 1; }
echo 'starts'

cp -r "$APP/lib" "$WORK/lib"
cp "$QT"/PySide6/Qt{Test,Widgets}.abi3.so "$WORK/lib/PySide6/"
cp "$QT"/PySide6/Qt/lib/libQt6{Test,Widgets}.so.6 "$WORK/lib/PySide6/Qt/lib/"
PYTHONPATH="$APP/host:$WORK/lib:$HERE/../.." /usr/bin/python3 -W ignore -B - <<'P'
import sys, unittest
import desktop, PySide6
from tests import test_desktop_window as W
assert '/.local/lib/allodial-key/' in desktop.__file__ and '/lib/PySide6/' in PySide6.__file__
assert W.window, 'the tests of the window would be skipped'
t = unittest.defaultTestLoader.loadTestsFromNames(
    'tests.' + n for n in ('test_desktop_window', 'test_desktop_passwords', 'test_desktop_key', 'test_desktop_hot', 'test_desktop_backup'))
sys.exit(not unittest.TextTestRunner().run(t).wasSuccessful())
P

"$APP/install.sh" remove
[ -z "$(find "$HOME/.local" -name '*allodial-key*' -not -path '*/share/allodial-key*')" ] || { echo 'something was left'; exit 1; }
[ "$(cat "$HOME/.local/share/allodial-key/kept")" = kept ] && echo 'removed, and what is the user'\''s is still there'

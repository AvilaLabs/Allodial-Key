#!/usr/bin/env bash
# The desktop app for Linux on x86-64, as a folder with an installer and as a .deb.
#   build.sh OUT [FIRMWARE.zip]     FIRMWARE.zip: the software for the board that the app installs (desktop/bundle.py)
# It holds this code, the libraries for signing and for reading QR codes, and Qt from the wheels named in qt.txt, less
# what the window does not use.  Python itself and OpenSSL are the system's.  QT=DIR takes Qt from a folder it is installed in, and downloads nothing.
set -euo pipefail
umask 022
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
OUT="$(mkdir -p "$1" && cd "$1" && pwd)"
FIRMWARE="${2:-}"
VERSION="${VERSION:-0.0.0}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "VERSION is like 0.1.0"; exit 1; }
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
APP="$WORK/allodial-key"

# this code, laid out as in the repository, because it looks for the phone's font and list of suffixes there
mkdir -p "$APP"/{host/build,phone/assets,phone/res/font,licenses,lib}
for part in authority browser desktop inbox; do
    (cd "$ROOT/host" && find $part -type f -not -path '*/__pycache__/*' -print0 | xargs -0 cp --parents -t "$APP/host")
done
cp "$ROOT/phone/assets/public_suffix_list.dat" "$APP/phone/assets/"
ln -s ../../../phone/assets/public_suffix_list.dat "$APP/host/browser/passkeys/"
cp "$ROOT/phone/res/font/inter.ttf" "$APP/phone/res/font/"
rm -rf "$APP/host/desktop/firmware"
if [ -n "$FIRMWARE" ]; then
    mkdir "$APP/host/desktop/firmware"
    cp "$FIRMWARE" "$APP/host/desktop/firmware/tdisplay.zip"
fi
"$ROOT/host/curve/build.sh" "$APP/host/build"
strip "$APP/host/build/libcurve.so"
"$ROOT/host/qr/build.sh" "$WORK/qr"         # reads a copy of the list from a photo
strip -o "$APP/host/build/libqrhost.so" "$WORK/qr/libqrhost.so"

# Qt
if [ -n "${QT:-}" ]; then
    cp -r "$QT/PySide6" "$QT/shiboken6" "$APP/lib/"
else
    python3 -m pip install --quiet --no-deps --no-compile --only-binary :all: --require-hashes --target "$APP/lib" -r "$HERE/qt.txt"
fi
find "$APP" -name __pycache__ -prune -exec rm -rf {} +
(cd "$APP/lib" && rm -rf ./*.dist-info bin)
(cd "$APP/lib/PySide6" && rm -rf Qt/{translations,metatypes,libexec} include typesystems glue doc scripts support/generate* \
    assistant balsam* designer linguist lrelease lupdate qml{cachegen,format,importscanner,lint,ls,typeregistrar} qsb rcc uic svgtoqml ./*.pyi \
    Qt/plugins/{designer,sqldrivers,printsupport,qmltooling,vectorimageformats,egldeviceintegrations,generic,wayland-graphics-integration-server} \
    Qt/plugins/imageformats/libqpdf.so Qt/plugins/platforminputcontexts/libqtvirtualkeyboardplugin.so \
    Qt/plugins/platforms/libq{eglfs,linuxfb,minimal,minimalegl,vkkhrdisplay,vnc}.so \
    Qt/qml/{QtTest,QtWayland,QtQml/StateMachine} Qt/qml/QtQuick/{LocalStorage,Particles,Pdf,Scene2D,Scene3D,Timeline,VectorImage,VirtualKeyboard,tooling} \
    Qt/qml/QtQuick/Controls/{FluentWinUI3,Fusion,Imagine,Material,Native,Universal,designer} \
    Qt/qml/QtQuick/Dialogs/quickimpl/qml/+{FluentWinUI3,Fusion,Imagine,Material,Universal})
python3 "$HERE/trim.py" "$APP/lib/PySide6"

cp "$ROOT/COPYING" "$APP/licenses/allodial-key.txt"
cp "$ROOT/LICENSE" "$APP/licenses/jade.txt"
cp "$ROOT/phone/inter-LICENSE.txt" "$APP/licenses/inter.txt"
cp "$ROOT/components/libwally-core/upstream/src/secp256k1/COPYING" "$APP/licenses/secp256k1.txt"
cp "$ROOT/components/k_quirc/LICENSE" "$APP/licenses/k_quirc.txt"
cp "$ROOT/components/cUR/LICENSE" "$APP/licenses/cur.txt"
cp "$HERE/qt-license.txt" "$APP/licenses/qt.txt"
cp "$HERE/allodial-key" "$HERE/allodial-key.desktop" "$HERE/install.sh" "$APP/"
cp "$ROOT/host/desktop/ui/logo.svg" "$APP/allodial-key.svg"
echo "$VERSION" > "$APP/VERSION"
chmod -R u=rwX,go=rX "$APP"
chmod 755 "$APP/allodial-key" "$APP/install.sh"

# the folder.  The same sources give the same files: times are fixed, and the order too
when='2026-01-01 00:00:00 UTC'
find "$APP" -exec touch -h -d "$when" {} +
name="allodial-key-$VERSION-linux-x86_64"
tar -C "$WORK" --sort=name --owner=0 --group=0 --numeric-owner --mtime="$when" --transform "s,^allodial-key,$name," \
    -cf - allodial-key | xz -T1 -6 > "$OUT/$name.tar.xz"

# the .deb, which can also let the person use the port
D="$WORK/deb"
mkdir -p "$D"/{DEBIAN,usr/bin,usr/lib/udev/rules.d,usr/share/applications,usr/share/icons/hicolor/scalable/apps,usr/share/doc/allodial-key}
rm "$APP/install.sh"
mv "$APP/allodial-key.desktop" "$D/usr/share/applications/"
mv "$APP/allodial-key.svg" "$D/usr/share/icons/hicolor/scalable/apps/"
cp "$APP/licenses/allodial-key.txt" "$D/usr/share/doc/allodial-key/copyright"
mv "$APP" "$D/usr/lib/allodial-key"
ln -s ../lib/allodial-key/allodial-key "$D/usr/bin/allodial-key"
cp "$HERE/70-allodial-key.rules" "$D/usr/lib/udev/rules.d/"
chmod 644 "$D/usr/lib/udev/rules.d/70-allodial-key.rules"
sed -e "s/@VERSION@/$VERSION/" -e "s/@SIZE@/$(find "$D/usr" -type f -printf '%s\n' | awk '{ n += int(($1 + 1023) / 1024) } END { print n }')/" "$HERE/control" > "$D/DEBIAN/control"
cp "$HERE/postinst" "$D/DEBIAN/"
chmod 755 "$D/DEBIAN/postinst"
find "$D" -exec touch -h -d "$when" {} +
SOURCE_DATE_EPOCH="$(date -d "$when" +%s)" dpkg-deb --root-owner-group -Zxz --build "$D" "$OUT/allodial-key_${VERSION}_amd64.deb" > /dev/null
(cd "$OUT" && sha256sum "$name.tar.xz" "allodial-key_${VERSION}_amd64.deb")

#!/usr/bin/env bash
# Builds the app from this repository's sources with the tools of the Android SDK, and downloads nothing.
#   build.sh          build/release.apk.  Signed if these are set, else build/release-unsigned.apk:
#                     KEYSTORE (a file), KEY_ALIAS, KEYSTORE_PASS (a file that holds the password)
#   build.sh debug    build/debug.apk, which can also talk to the software device; its key is thrown away with build/
set -euo pipefail
. "$(dirname "$0")/common.sh"
KIND="${1:-release}"
[ "$KIND" = release ] || [ "$KIND" = debug ] || { echo "build.sh [debug]"; exit 1; }
OUT="$HERE/build/$KIND"
VERSION=0.1.0 NUMBER=1
rm -rf "$OUT"
mkdir -p "$OUT"/{gen,classes,dex,words,apk/lib}
cd "$OUT"

# the resources, and R.java
cp "$HERE/AndroidManifest.xml" manifest.xml
more=()
if [ $KIND = debug ]; then
    sed -i 's|<application|<uses-permission android:name="android.permission.INTERNET" />\n    &|' manifest.xml
    more=(--debug-mode)
fi
cp "$HERE/../host/authority/bip39-english.txt" words/
"$TOOLS/aapt2" compile --dir "$HERE/res" -o res.zip
"$TOOLS/aapt2" link -o base.apk -I "$PLATFORM" --manifest manifest.xml --java gen -A "$HERE/assets" -A words "${more[@]}" \
    --min-sdk-version 30 --target-sdk-version 36 --version-code $NUMBER --version-name $VERSION res.zip

# the code
javac --release 17 -Xlint:all,-serial,-options,-deprecation -XDsuppressNotes -Werror -cp "$PLATFORM" -d classes \
    $(find gen "$HERE/src" "$HERE/$KIND" -name '*.java')
[ $KIND = debug ] && mode=--debug || mode=--release
"$TOOLS/d8" $mode --min-api 30 --lib "$PLATFORM" --output dex $(find classes -name '*.class')
python3 "$HERE/tests/api_levels.py" "$TOOLS/dexdump" "${PLATFORM%/*}/data/api-versions.xml" dex/classes.dex 30

# the library
clang="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
for t in arm64-v8a:aarch64-linux-android armeabi-v7a:armv7a-linux-androideabi x86_64:x86_64-linux-android; do
    mkdir -p "apk/lib/${t%:*}"
    native "$clang/${t#*:}30-clang" "apk/lib/${t%:*}/liballodialkey.so"
done

# together.  The same sources give the same file: times are fixed and the order too
cp base.apk raw.apk
cp dex/classes.dex apk/
mkdir apk/licenses
cp "$HERE/THIRD-PARTY.txt" "$HERE/inter-LICENSE.txt" apk/licenses/
cp "$CURVE/COPYING" apk/licenses/secp256k1.txt
cp "$QUIRC/LICENSE" apk/licenses/k_quirc.txt
find apk -exec touch -t 202001010000 {} +
(cd apk && find lib -type f | sort | zip -q -X -0 ../raw.apk -@ && find classes.dex licenses -type f | sort | zip -q -X -9 ../raw.apk -@)
"$TOOLS/zipalign" -P 16 4 raw.apk "$KIND-unsigned.apk"
"$TOOLS/zipalign" -c -P 16 4 "$KIND-unsigned.apk"

made="$HERE/build/$KIND.apk"
rm -f "$HERE/build/$KIND"*.apk
if [ $KIND = debug ]; then
    key="$HERE/build/debug.keystore"
    [ -e "$key" ] || keytool -genkeypair -keystore "$key" -storepass throwaway -alias debug -keyalg EC -groupname secp256r1 \
        -validity 10000 -dname 'CN=throwaway' > /dev/null 2>&1
    "$TOOLS/apksigner" sign --ks "$key" --ks-pass pass:throwaway --v4-signing-enabled false --out "$made" debug-unsigned.apk
elif [ -n "${KEYSTORE:-}" ]; then
    "$TOOLS/apksigner" sign --ks "$KEYSTORE" --ks-key-alias "$KEY_ALIAS" --ks-pass "file:$KEYSTORE_PASS" --v4-signing-enabled false \
        --out "$made" release-unsigned.apk
else
    made="$HERE/build/release-unsigned.apk"
    cp release-unsigned.apk "$made"
fi

# a release can neither reach the internet nor be talked to by a test
if [ $KIND = release ]; then
    allowed="android.permission.CAMERA android.permission.HIDE_OVERLAY_WINDOWS android.permission.USE_BIOMETRIC"
    has=$("$TOOLS/aapt2" dump badging "$made" | sed -n "s/^uses-permission[^:]*: name='\([^']*\)'.*/\1/p" | sort | xargs)
    [ "$has" = "$allowed" ] || { echo "permissions: $has"; exit 1; }
    "$TOOLS/aapt2" dump badging "$made" | grep -q application-debuggable && { echo "debuggable"; exit 1; }
    [ "$(unzip -l "$made" | grep -c '\.dex$')" = 1 ] || { echo "more than one classes.dex"; exit 1; }
    unzip -p "$made" classes.dex > check.dex
    "$TOOLS/dexdump" check.dex > dump.txt
    ! grep -E "TcpLine|Ljava/net/(Socket|ServerSocket|Datagram|URL;|URLConnection|Http)|Landroid/net/(Network|Connectivity|LocalSocket)|Landroid/webkit" dump.txt ||
        { echo "a release that has a way out"; exit 1; }
    echo "checked: permissions are $has; $(grep -c "Class descriptor" dump.txt) classes, none for a network"
fi
ls -l "$made" | awk '{print $9, $5}'

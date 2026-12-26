#!/usr/bin/env bash
# build/testpage.apk, which a debug build takes for a browser, and build/testapp.apk, the same as an app it does not know:
# to try the filling in of passwords on.  Signed by the debug build's key, after build.sh debug
set -euo pipefail
PHONE="$(cd "$(dirname "$0")/../.." && pwd)"
. "$PHONE/common.sh"
OUT="$PHONE/build/testpage"
rm -rf "$OUT"
mkdir -p "$OUT"
cd "$OUT"
javac --release 17 -cp "$PLATFORM" -d classes "$PHONE/tests/page/Page.java"
"$TOOLS/d8" --min-api 30 --lib "$PLATFORM" --output . $(find classes -name '*.class')
for name in testpage testapp; do
    "$TOOLS/aapt2" link -o $name.apk -I "$PLATFORM" --manifest "$PHONE/tests/page/AndroidManifest.xml" --min-sdk-version 30 \
        --target-sdk-version 36 --rename-manifest-package org.avilalabs.allodialkey.$name
    zip -q $name.apk classes.dex
    "$TOOLS/zipalign" -f 4 $name.apk even.apk
    "$TOOLS/apksigner" sign --ks "$PHONE/build/debug.keystore" --ks-pass pass:throwaway --v4-signing-enabled false --out "$PHONE/build/$name.apk" even.apk
done

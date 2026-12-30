#!/usr/bin/env bash
# To try the filling in of passwords on, the same three times: build/testpage.apk, which a debug build takes for a browser,
# build/testapp.apk, an app it does not know, with a name made to mislead, and build/testbrowser.apk, a browser it does not
# know.  Signed by the debug build's key, after build.sh debug.
# testdrive.apk and testmessages.apk have the names of the two apps that may ask this one for something, and testfalse.apk has the
# name of the first and another key.  `am start ... --es ask key` or `device` asks, and the page shows what came back
set -euo pipefail
PHONE="$(cd "$(dirname "$0")/../.." && pwd)"
. "$PHONE/common.sh"
OUT="$PHONE/build/testpage"
rm -rf "$OUT"
mkdir -p "$OUT"
cd "$OUT"
javac --release 17 -cp "$PLATFORM" -d classes "$PHONE/tests/page/Page.java"
"$TOOLS/d8" --min-api 30 --lib "$PLATFORM" --output . $(find classes -name '*.class')
[ -f "$PHONE/build/other.keystore" ] || keytool -genkeypair -keystore "$PHONE/build/other.keystore" -storepass throwaway -alias other \
    -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=somebody else" 2> /dev/null
for name in testpage testapp testbrowser testdrive testmessages testfalse; do
    package=org.avilalabs.allodialkey.$name keys=debug change=
    case $name in
        testdrive) package=org.avilalabs.allodialsuite ;;
        testmessages) package=org.avilalabs.allodialmessages ;;
        testfalse) package=org.avilalabs.allodialsuite keys=other ;;
        testpage) change= ;;
        testapp) change='s|Test page|\&#x202e;knab ym\&#x202c;\&#x2028;\&#x2028;The bank|' ;;
        testbrowser) change='s|</activity>|<intent-filter><action android:name="android.intent.action.VIEW" /><category android:name="android.intent.category.BROWSABLE" /><category android:name="android.intent.category.DEFAULT" /><data android:scheme="https" /></intent-filter>&|' ;;
    esac
    sed "$change" "$PHONE/tests/page/AndroidManifest.xml" > $name.xml
    "$TOOLS/aapt2" link -o $name.apk -I "$PLATFORM" --manifest $name.xml --min-sdk-version 30 \
        --target-sdk-version 36 --rename-manifest-package $package
    zip -q $name.apk classes.dex
    "$TOOLS/zipalign" -f 4 $name.apk even.apk
    "$TOOLS/apksigner" sign --ks "$PHONE/build/$keys.keystore" --ks-pass pass:throwaway --v4-signing-enabled false --out "$PHONE/build/$name.apk" even.apk
done

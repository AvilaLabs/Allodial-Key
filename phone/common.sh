# Where the tools are, for build.sh and test.sh; each can be set from outside.  Nothing is downloaded
SDK="${ANDROID_SDK:-$HOME/Android/Sdk}"
TOOLS="${BUILD_TOOLS:-$SDK/build-tools/36.0.0}"
PLATFORM="${ANDROID_JAR:-$SDK/platforms/android-36/android.jar}"
NDK="${ANDROID_NDK:-$SDK/ndk/26.3.11579264}"
export JAVA_HOME="${JDK:-$HOME/Android/jdk21}"
export PATH="$JAVA_HOME/bin:$PATH"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CURVE="$HERE/../components/libwally-core/upstream/src/secp256k1"
QUIRC="$HERE/../components/k_quirc"

# native COMPILER OUT [FLAG...]: the library, with the same options for the reader as the device's.  secp256k1 comes whole,
# and what adding to a key and signing do not use is left out again
native() {
    local cc="$1" out="$2"
    shift 2
    local common=(-O2 -fPIC -fvisibility=hidden -ffunction-sections -fdata-sections -Wall)
    local tmp="$out.d"
    rm -rf "$tmp"
    mkdir -p "$tmp"
    for f in secp256k1 precomputed_ecmult precomputed_ecmult_gen; do
        "$cc" "$@" "${common[@]}" -w -DENABLE_MODULE_ECDH=1 -DENABLE_MODULE_EXTRAKEYS=1 -DENABLE_MODULE_SCHNORRSIG=1 \
            -I"$CURVE" -I"$CURVE/include" -I"$CURVE/src" -c "$CURVE/src/$f.c" -o "$tmp/$f.o"
    done
    for f in k_quirc k_quirc_decode k_quirc_identify k_quirc_version; do
        "$cc" "$@" "${common[@]}" -DK_QUIRC_ADAPTIVE_THRESHOLD -DK_QUIRC_BILINEAR_THRESHOLD \
            -I"$QUIRC/include" -c "$QUIRC/src/$f.c" -o "$tmp/$f.o"
    done
    "$cc" "$@" "${common[@]}" -Wextra -Wno-unused-parameter -I"$QUIRC/include" -I"$CURVE/include" -c "$HERE/native/native.c" \
        -o "$tmp/native.o"
    echo '{ global: Java_*; local: *; };' > "$tmp/exports"
    "$cc" "$@" -shared -Wl,--version-script="$tmp/exports" -Wl,--gc-sections -Wl,-z,max-page-size=16384 \
        -Wl,--no-undefined -Wl,--build-id=none -s \
        "$tmp"/*.o -lm -o "$out"
    rm -r "$tmp"
}

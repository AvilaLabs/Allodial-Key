#!/usr/bin/env bash
# Build libcurve.so: libsecp256k1, the C library that Bitcoin Core signs with, from the same sources as the device's
# (components/libwally-core), for host/authority/secp.py.  Its work with secret keys takes the same time whatever the key.
# On macOS it is libcurve.dylib, and on Windows curve.dll (from Git's bash, with a MinGW gcc), which needs no other DLL.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
S="$HERE/../../components/libwally-core/upstream/src/secp256k1"
OUT="${1:-$HERE/../build}"
case "$(uname -s)" in
    Darwin) CC="${CC:-clang}" LIB=libcurve.dylib HOW="-dynamiclib -Wno-unknown-warning-option" ;;
    MINGW*|MSYS*) CC="${CC:-gcc}" LIB=curve.dll HOW="-shared -static -DDLL_EXPORT" ;;
    *) CC="${CC:-gcc}" LIB=libcurve.so HOW=-shared ;;
esac
mkdir -p "$OUT"
$CC -O2 -fPIC $HOW -fvisibility=hidden -Wall -Wno-unused-function -Wno-nonnull-compare \
    -DENABLE_MODULE_ECDH=1 -DENABLE_MODULE_EXTRAKEYS=1 -DENABLE_MODULE_SCHNORRSIG=1 \
    -I"$S" -I"$S/include" -I"$S/src" "$S/src/secp256k1.c" "$S/src/precomputed_ecmult.c" "$S/src/precomputed_ecmult_gen.c" \
    -o "$OUT/$LIB.new"
mv "$OUT/$LIB.new" "$OUT/$LIB"
echo "built $OUT/$LIB"

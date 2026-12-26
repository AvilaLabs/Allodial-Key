#!/usr/bin/env bash
# Build libcurve.so: libsecp256k1, the C library that Bitcoin Core signs with, from the same sources as the device's
# (components/libwally-core), for host/authority/secp.py.  Its work with secret keys takes the same time whatever the key.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
S="$HERE/../../components/libwally-core/upstream/src/secp256k1"
OUT="${1:-$HERE/../build}"
mkdir -p "$OUT"
${CC:-gcc} -O2 -fPIC -shared -fvisibility=hidden -Wall -Wno-unused-function -Wno-nonnull-compare \
    -DENABLE_MODULE_ECDH=1 -DENABLE_MODULE_EXTRAKEYS=1 -DENABLE_MODULE_SCHNORRSIG=1 \
    -I"$S" -I"$S/include" -I"$S/src" "$S/src/secp256k1.c" "$S/src/precomputed_ecmult.c" "$S/src/precomputed_ecmult_gen.c" \
    -o "$OUT/libcurve.so.new"
mv "$OUT/libcurve.so.new" "$OUT/libcurve.so"
echo "built $OUT/libcurve.so"

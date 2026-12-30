#!/usr/bin/env bash
# Build the C test drivers for the message checks and page layout with ASan and UBSan.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
MAIN="$HERE/../../../main"
OUT="${1:-$HERE/../../build}"
mkdir -p "$OUT"
CFLAGS="-std=c11 -Wall -Wextra -Werror -Wshadow -Wformat=2 -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all"
for t in message_cli fuzz_message statement_cli plc_cli; do
    gcc $CFLAGS "$HERE/$t.c" "$MAIN/authority_message.c" "$MAIN/authority_pages.c" "$MAIN/authority_plc.c" -o "$OUT/$t"
done
gcc $CFLAGS -DALLODIAL_TESTS "$HERE/hashsig_cli.c" "$MAIN/authority_hashsig.c" -o "$OUT/hashsig_cli"
gcc -std=c11 -Wall -Wextra -Werror -O2 "$HERE/stack_cli.c" "$MAIN/authority_hashsig.c" -pthread -o "$OUT/stack_cli"
gcc $CFLAGS "$HERE/origins_cli.c" "$MAIN/origins.c" -o "$OUT/origins_cli"
gcc $CFLAGS "$HERE/write_limit_cli.c" "$MAIN/write_limit.c" -o "$OUT/write_limit_cli"
echo "built in $OUT"

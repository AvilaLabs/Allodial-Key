#!/usr/bin/env bash
# The tests that need no phone.  `test.sh` compiles the whole app, and runs the part without pages on this computer's Java,
# against docs/examples.json and the Python code in host/.  `test.sh device PORT` tries it with the software device, which has to be running there:
#   LD_LIBRARY_PATH=build_linux/libjade build_linux/libjade/libjade_daemon --tcp PORT
# `test.sh keep VERSION` adds the phone's file to host/tests/kept/, once, when a version is released.
set -euo pipefail
. "$(dirname "$0")/common.sh"
OUT="$HERE/build/test"
rm -rf "$OUT"
mkdir -p "$OUT/classes" "$OUT/files" "$OUT/device"
javac --release 17 -Xlint:all,-serial -Werror -d "$OUT/classes" "$HERE"/src/org/avilalabs/allodialkey/core/*.java \
    "$HERE"/debug/org/avilalabs/allodialkey/TcpLine.java "$HERE"/tests/*.java
native "${CC:-gcc}" "$OUT/liballodialkey.so" -DALLODIAL_TESTS -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux"
run() { java -Xmx512m "-Djava.library.path=$OUT" -cp "$OUT/classes" "org.avilalabs.allodialkey.core.$1" "${@:2}"; }
if [ "${1:-}" = device ]; then
    for seeds in 1 3; do
        rm -rf "$OUT"/device/*
        python3 "$HERE/tests/python_side.py" computer "$OUT/device" "$2" $seeds
        run OnDevice "$OUT/device" "$2" first
        python3 "$HERE/tests/python_side.py" again "$OUT/device" "$2" $seeds
        run OnDevice "$OUT/device" "$2" second
        python3 "$HERE/tests/python_side.py" signed "$OUT/device" $seeds
    done
    exit
fi
if [ "${1:-}" = keep ]; then
    run Main "$HERE/../host/tests/kept/$2" keep
    exit
fi
# the pages can't run here, but they have to compile, in both kinds of build
for kind in debug release; do
    mkdir -p "$OUT/$kind"
    (cd "$OUT/$kind" && classes $kind)
done
echo "the pages compile"
# every trouble has its words
for w in $(sed -n '/enum What/,/}/p' "$HERE/src/org/avilalabs/allodialkey/core/Trouble.java" | grep -oE '\b[A-Z]+(_[A-Z]+)*\b' | tr A-Z a-z); do
    grep -q "name=\"trouble_$w\"" "$HERE/res/values/strings.xml" || { echo "no words for trouble_$w"; exit 1; }
done
python3 "$HERE/tests/python_side.py" make "$OUT/files"
run Main "$OUT/files" "$HERE/.."
python3 "$HERE/tests/python_side.py" check "$OUT/files"

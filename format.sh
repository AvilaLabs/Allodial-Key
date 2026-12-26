#!/bin/bash
# Format the firmware's C code, and check main/Kconfig.projbuild if ESP-IDF is there to do it.
set -eo pipefail
cd "$(dirname "$0")"

CLANG_FORMAT=clang-format-19
if ! command -v ${CLANG_FORMAT} > /dev/null 2>&1; then
    echo "ERROR: ${CLANG_FORMAT} command not found, please install it"
    exit 1
fi
(cd main && ${CLANG_FORMAT} -i *.c *.h */*.{c,h,inc})
(cd libjade && ${CLANG_FORMAT} -i $(ls *.c *.h | grep -v miniz) selfcheck/*.c */*.h */*/*.h)

KCONFIG_FILE=main/Kconfig.projbuild
if [ -x "${IDF_PATH}/tools/ci/check_kconfigs.py" ]; then
    rm -f ${KCONFIG_FILE}.new
    "${IDF_PATH}/tools/ci/check_kconfigs.py" ${KCONFIG_FILE} || true
    [ -f ${KCONFIG_FILE}.new ] && mv ${KCONFIG_FILE}.new ${KCONFIG_FILE}
fi

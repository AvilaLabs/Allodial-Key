// Lines in, one line out for each:
//   read <hex>              the entries of a stored list as "<id>:<value> ...", "none" if it is refused
//   put <id>:<value> ...    the list as it is stored after these, in hex
#include "../../../main/origins.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t unhex(const char* s, uint8_t* out, const size_t max)
{
    size_t n = 0;
    for (unsigned v; s[2 * n] && sscanf(s + 2 * n, "%2x", &v) == 1; ++n) {
        if (n == max) {
            abort();
        }
        out[n] = (uint8_t)v;
    }
    return n;
}

int main(void)
{
    static char line[65536];
    while (fgets(line, sizeof(line), stdin)) {
        origins_t list = { 0 };
        uint8_t out[ORIGINS_LEN_MAX];
        const char* const what = strtok(line, " \n");
        const char* arg = strtok(NULL, " \n");
        if (!strcmp(what, "read")) {
            static uint8_t in[8192];
            const size_t len = arg ? unhex(arg, in, sizeof(in)) : 0;
            uint8_t* const exact = malloc(len ? len : 1); // (so that a byte read beyond it is noticed)
            memcpy(exact, in, len);
            memset(&list, 0xff, sizeof(list));
            const bool ok = origins_read(exact, len, &list);
            if (ok && (origins_write(&list, out) != len || memcmp(out, exact, len))) {
                abort();
            }
            if (!ok && list.count) {
                abort();
            }
            free(exact);
            for (size_t i = 0; i < list.count; ++i) {
                for (size_t j = 0; j < ORIGIN_ID_LEN; ++j) {
                    printf("%02x", list.at[i].id[j]);
                }
                printf(":%u ", origins_find(&list, list.at[i].id));
            }
            printf(ok ? "\n" : "none\n");
        } else {
            for (; arg; arg = strtok(NULL, " \n")) {
                uint8_t id[ORIGIN_ID_LEN];
                char hex[2 * ORIGIN_ID_LEN + 1] = "";
                memcpy(hex, arg, 2 * ORIGIN_ID_LEN);
                unhex(hex, id, sizeof(id));
                origins_put(&list, id, (uint8_t)atoi(arg + 2 * ORIGIN_ID_LEN + 1));
            }
            const size_t len = origins_write(&list, out);
            for (size_t i = 0; i < len; ++i) {
                printf("%02x", out[i]);
            }
            printf("\n");
        }
    }
    return 0;
}

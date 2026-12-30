// The records of public accounts, as the device reads and shows them.  Lines in, one JSON value per line out:
//   read <hex>                                       -> null (refused), or what it says
//   show <wallet> <did> <from> <to> <key> <new key>  -> [[title, body], ...], or null
//   key <wallet> <did>                               -> the same for giving out the key
//   cid <hash>                                       -> what the next one calls the one with this SHA-256
#include "common.h"

static void print_text(const auth_text_t* t)
{
    char s[AUTH_PLC_TEXT_MAX + 1];
    memcpy(s, t->s ? t->s : "", t->len);
    s[t->len] = '\0';
    print_json_string(s);
}

// An exact-size copy on the heap, so that a read past the end is caught
static uint8_t* bytes_of(const char* hex, size_t* len)
{
    *len = strlen(hex) / 2;
    uint8_t* const p = malloc(*len ? *len : 1);
    unhex(hex, strlen(hex), (char*)p, *len);
    return p;
}

int main(void)
{
    static char line[2 * (2 * 2 * AUTH_PLC_OP_MAX) + 1024];
    while (fgets(line, sizeof(line), stdin)) {
        char* f[7];
        for (int i = 0; i < 7; ++i) {
            f[i] = strtok(i ? NULL : line, " \r\n");
        }
        if (!strcmp(f[0], "read")) {
            size_t len = 0;
            uint8_t* const data = bytes_of(f[1] ? f[1] : "", &len);
            auth_plc_op_t op;
            if (!auth_plc_parse(data, len, &op)) {
                printf("null\n");
                free(data);
                continue;
            }
            printf("{\"sig\":");
            print_text(&op.sig);
            printf(",\"prev\":");
            print_text(&op.prev);
            printf(",\"rotationKeys\":[");
            for (size_t i = 0; i < op.n_keys; ++i) {
                printf("%s", i ? "," : "");
                print_text(&op.keys[i]);
            }
            printf("],\"alsoKnownAs\":[");
            for (size_t i = 0; i < op.n_names; ++i) {
                printf("%s", i ? "," : "");
                print_text(&op.names[i]);
            }
            printf("],\"verificationMethods\":{");
            for (size_t i = 0; i < op.n_methods; ++i) {
                printf("%s", i ? "," : "");
                print_text(&op.methods[i].name);
                printf(":");
                print_text(&op.methods[i].key);
            }
            printf("},\"services\":{");
            for (size_t i = 0; i < op.n_services; ++i) {
                printf("%s", i ? "," : "");
                print_text(&op.services[i].name);
                printf(":{\"type\":");
                print_text(&op.services[i].type);
                printf(",\"endpoint\":");
                print_text(&op.services[i].endpoint);
                printf("}");
            }
            printf("}}\n");
            free(data);
        } else if (!strcmp(f[0], "cid")) {
            size_t len = 0;
            uint8_t* const hash = bytes_of(f[1], &len);
            char cid[AUTH_PLC_CID_LEN + 1];
            if (len != 32) {
                abort();
            }
            auth_plc_cid(hash, cid);
            printf("\"%s\"\n", cid);
            free(hash);
        } else {
            const bool show = !strcmp(f[0], "show");
            if (!auth_plc_did_valid(f[2], strlen(f[2]))) {
                printf("null\n");
                continue;
            }
            auth_request_t r = { .kind = show ? AUTH_REQ_PLC : AUTH_REQ_PLC_KEY,
                .wallet = (uint32_t)strtoul(f[1], NULL, 10),
                .context = f[2],
                .context_len = strlen(f[2]),
                .hash = (const uint8_t*)"\xde\xad\xbe\xef",
                .slots = 1 };
            uint8_t *a = NULL, *b = NULL;
            auth_plc_op_t from, to;
            if (show) {
                size_t na = 0, nb = 0;
                a = bytes_of(f[3], &na);
                b = bytes_of(f[4], &nb);
                if (!auth_plc_parse(a, na, &from) || !auth_plc_parse(b, nb, &to)) {
                    abort();
                }
                r.plc_from = &from;
                r.plc_to = &to;
                r.plc_key_from = (auth_text_t){ .s = f[5], .len = strlen(f[5]) };
                r.plc_key_to = (auth_text_t){ .s = f[6], .len = strlen(f[6]) };
            }
            check_pages(&r, 1);
            printf("\n");
            free(a);
            free(b);
        }
    }
    return 0;
}

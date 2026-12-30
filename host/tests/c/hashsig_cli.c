// Test driver: one command per line on stdin, one result line on stdout.
//   key <secret32>                      -> public key
//   sign <secret32> <msg> <r16>         -> signature
//   verify <pk32> <msg> <sig>           -> 1 or 0
//   random <secret32> <msg> <random16>  -> R as the standard makes it
//   rdev <secret32> <msg> <commit32>    -> device part of R
//   rand <rdev16> <entropy32>           -> R from both
//   fault <secret32> <msg> <r16> <tree1> <beside1> -> what signing for real says with one wrong bit: "first" or "again" if that
//                                          run was refused and the signature wiped, and else its SHA-256 (0 00: no wrong bit)
// and for NIST's examples, with the private key as the standard writes it and M' or M as it is:
//   nistkey <sk_seed||sk_prf||pk_seed>  -> public key
//   nistsign <the same> <m> <r16>       -> signature
//   nistverify <pk32> <m> <sig>         -> 1 or 0
// Hex arguments; "-" is an empty message.
#include "../../../main/authority_hashsig.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t unhex(const char* s, uint8_t* out, size_t max)
{
    if (!strcmp(s, "-")) {
        return 0;
    }
    const size_t n = strlen(s) / 2;
    if (n > max) {
        exit(2);
    }
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) {
            exit(2);
        }
        out[i] = (uint8_t)v;
    }
    return n;
}

static void hex(const uint8_t* d, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        printf("%02x", d[i]);
    }
    printf("\n");
}

// Signed in pieces that each have a block of their own, as on the device, so that the sanitizer sees a write past one
static void sign(const auth_hs_key_t* k, const uint8_t* msg, const size_t len, const uint8_t* r, const bool internal)
{
    auth_hs_sig_t sig;
    uint8_t pk[AUTH_HS_PK_LEN];
    for (size_t i = 0; i < AUTH_HS_PIECES; i++) {
        sig.piece[i] = malloc(auth_hs_piece_len(i));
    }
    (internal ? auth_hs_sign_internal : auth_hs_sign)(k, msg, len, r, &sig);
    auth_hs_public(k, pk);
    if (!internal && !auth_hs_verify_pieces(pk, msg, len, &sig)) {
        exit(3);
    }
    uint8_t* const out = malloc(AUTH_HS_SIG_LEN);
    for (size_t at = 0; at < AUTH_HS_SIG_LEN; at += 2048) { // in the parts that the device sends
        const size_t n = AUTH_HS_SIG_LEN - at < 2048 ? AUTH_HS_SIG_LEN - at : 2048;
        auth_hs_read(&sig, at, n, out + at);
    }
    hex(out, AUTH_HS_SIG_LEN);
    free(out);
    for (size_t i = 0; i < AUTH_HS_PIECES; i++) {
        free(sig.piece[i]);
    }
}

static void step(void* ctx, const unsigned done, const unsigned of)
{
    unsigned* const last = ctx;
    if (done != *last % of + 1 || done > of) {
        exit(4); // it never goes back within a run, and ends full
    }
    *last = done;
}

static void fault(const auth_hs_key_t* k, const uint8_t* msg, const size_t len, const uint8_t* r)
{
    auth_hs_sig_t sig;
    uint8_t pk[AUTH_HS_PK_LEN], digest[32];
    unsigned last = 0;
    const auth_hs_progress_t progress = { .step = step, .ctx = &last };
    for (size_t i = 0; i < AUTH_HS_PIECES; i++) {
        sig.piece[i] = malloc(auth_hs_piece_len(i));
    }
    auth_hs_public(k, pk);
    const char* refused = NULL;
    if (!auth_hs_sign_first(k, pk, msg, len, r, &sig, digest, &progress)) {
        refused = "first";
    } else if (!auth_hs_sign_again(k, msg, len, r, &sig, digest, &progress)) {
        refused = "again";
    }
    auth_hs_fault_in = 0;
    if (refused) {
        for (size_t i = 0; i < AUTH_HS_PIECES; i++) {
            for (size_t n = 0; n < auth_hs_piece_len(i); n++) {
                if (sig.piece[i][n]) {
                    exit(5);
                }
            }
        }
        printf("%s\n", refused);
    } else {
        hex(digest, sizeof(digest));
    }
    for (size_t i = 0; i < AUTH_HS_PIECES; i++) {
        free(sig.piece[i]);
    }
}

static char line[60000], a[40000], b[40000], c[40000], cmd[16];
static uint8_t x[20000], y[20000], z[20000];

int main(void)
{
    while (fgets(line, sizeof(line), stdin)) {
        a[0] = b[0] = c[0] = 0;
        unsigned tree = 0, beside = 0;
        if (sscanf(line, "%15s %39999s %39999s %39999s %2x %2x", cmd, a, b, c, &tree, &beside) < 2) {
            continue;
        }
        const bool nist = !strncmp(cmd, "nist", 4);
        const char* const what = nist ? cmd + 4 : cmd;
        auth_hs_key_t k;
        if (strcmp(what, "verify") && strcmp(what, "rand")) {
            unhex(a, x, nist ? 48 : 32);
            if (nist) {
                auth_hs_key_from_seeds(x, x + 16, x + 32, &k);
            } else {
                auth_hs_key(x, &k);
            }
        }
        uint8_t out[AUTH_HS_PK_LEN];
        if (!strcmp(what, "key")) {
            auth_hs_public(&k, out);
            hex(out, AUTH_HS_PK_LEN);
        } else if (!strcmp(what, "sign")) {
            const size_t ml = unhex(b, y, sizeof(y));
            unhex(c, z, 16);
            sign(&k, y, ml, z, nist);
        } else if (!strcmp(cmd, "fault")) {
            const size_t ml = unhex(b, y, sizeof(y));
            unhex(c, z, 16);
            auth_hs_fault_in = tree;
            auth_hs_fault_beside = beside;
            fault(&k, y, ml, z);
        } else if (!strcmp(what, "verify")) {
            unhex(a, x, 32);
            const size_t ml = unhex(b, y, sizeof(y));
            const size_t sl = unhex(c, z, sizeof(z));
            uint8_t* m = malloc(ml ? ml : 1); // exact-size copies so ASan sees any overread
            uint8_t* s = malloc(sl ? sl : 1);
            memcpy(m, y, ml);
            memcpy(s, z, sl);
            printf("%d\n", (nist ? auth_hs_verify_internal : auth_hs_verify)(x, m, ml, s, sl) ? 1 : 0);
            free(m);
            free(s);
        } else if (!strcmp(cmd, "random")) {
            const size_t ml = unhex(b, y, sizeof(y));
            unhex(c, z, 16);
            auth_hs_random(&k, z, y, ml, out);
            hex(out, AUTH_HS_N);
        } else if (!strcmp(cmd, "rdev")) {
            const size_t ml = unhex(b, y, sizeof(y));
            unhex(c, z, 32);
            auth_hs_device_part(&k, y, ml, z, out);
            hex(out, AUTH_HS_N);
        } else if (!strcmp(cmd, "rand")) {
            unhex(a, x, 16);
            unhex(b, y, 32);
            auth_hs_randomizer(x, y, out);
            hex(out, AUTH_HS_N);
        } else {
            return 2;
        }
        fflush(stdout);
    }
    return 0;
}

// What a hash-based signature leaves on the stack of whoever makes it: nothing that comes from the key.  Built without the
// sanitizers, which lay out a stack of their own.
#define _GNU_SOURCE
#include "../../../main/authority_hashsig.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define STACK (256 * 1024)
#define PAINT 0xa5
#define OWN 1024 // the frames of work() and of what it calls directly, where the key's own bytes are looked for one by one
#define RETURN 16 // of the last wipe itself: where it returns to

static uint8_t* stack;
static uint8_t secret[32];
static auth_hs_key_t key;
static auth_hs_sig_t sig;
static uint8_t* top; // where the frame of work() is

static void* work(void* what)
{
    static uint8_t digest[32], r[AUTH_HS_N], pk[AUTH_HS_PK_LEN], commitment[32];
    top = __builtin_frame_address(0);
    switch (*(const char*)what) {
    case 'k':
        auth_hs_key(secret, &key);
        break;
    case 'd':
        auth_hs_device_part(&key, digest, sizeof(digest), commitment, r);
        break;
    case 'r':
        auth_hs_random(&key, commitment, digest, sizeof(digest), r);
        break;
    default:
        auth_hs_public(&key, pk);
        if (!auth_hs_sign_first(&key, pk, commitment, sizeof(commitment), r, &sig, digest, NULL)
            || !auth_hs_sign_again(&key, commitment, sizeof(commitment), r, &sig, digest, NULL)) {
            exit(2);
        }
    }
    return NULL;
}

static bool there(const uint8_t* what, const size_t len)
{
    uint8_t turned[32]; // as SHA-256 reads it into its words
    for (size_t i = 0; i < len; i++) {
        turned[i] = what[i ^ 3];
    }
    for (size_t i = 0; i + 8 <= STACK; i++) {
        if (!memcmp(stack + i, what, 8) || !memcmp(stack + i, turned, 8)) {
            return true;
        }
    }
    return false;
}

int main(void)
{
    for (size_t i = 0; i < sizeof(secret); i++) {
        secret[i] = (uint8_t)(0x31 + 7 * i);
    }
    for (size_t i = 0; i < AUTH_HS_PIECES; i++) {
        sig.piece[i] = malloc(auth_hs_piece_len(i));
    }
    stack = aligned_alloc(4096, STACK);
    const char* const kinds[] = { "key", "device part", "random", "signature" };
    int bad = 0;
    for (size_t n = 0; n < 4; n++) {
        memset(stack, PAINT, STACK);
        pthread_attr_t attr;
        pthread_t t;
        if (pthread_attr_init(&attr) || pthread_attr_setstack(&attr, stack, STACK)
            || pthread_create(&t, &attr, work, (void*)kinds[n]) || pthread_join(t, NULL)) {
            return 3;
        }
        const bool found = there(secret, 32) || there(key.sk_seed, AUTH_HS_N) || there(key.sk_prf, AUTH_HS_N);
        // Below those frames there are one-time secrets too, so nothing at all may be left there
        size_t left = 0;
        const uint8_t* deepest = NULL;
        for (const uint8_t* p = stack; p < top - OWN; p++) {
            if (*p != PAINT) {
                deepest = deepest ? deepest : p;
                left += *p != 0;
            }
        }
        printf("%s: %s, %zu bytes left, %zd deep\n", kinds[n], found ? "KEY FOUND" : "no key", left, deepest ? top - deepest : 0);
        bad |= found || left > RETURN;
    }
    return bad;
}

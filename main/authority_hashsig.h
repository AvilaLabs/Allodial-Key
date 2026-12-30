#ifndef AUTHORITY_HASHSIG_H_
#define AUTHORITY_HASHSIG_H_

// The hash-based signature of an owner key: SLH-DSA-SHA2-128f, which NIST published as FIPS 205, the pure kind with an
// empty context.  Any program that knows the standard can check one.  It takes nothing but SHA-256.
// host/authority/hashsig.py is the reference and says which two things are made in our own way; this file has to give
// the same keys and signatures, byte for byte.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AUTH_HS_N 16
#define AUTH_HS_PK_LEN (2 * AUTH_HS_N)
#define AUTH_HS_SIG_LEN 17088
#define AUTH_HS_COMMITMENT_LEN 32
#define AUTH_HS_ENTROPY_LEN 32
#define AUTH_HS_PIECES 14

typedef struct {
    uint8_t sk_seed[AUTH_HS_N];
    uint8_t sk_prf[AUTH_HS_N];
    uint8_t pk_seed[AUTH_HS_N];
    uint8_t root[AUTH_HS_N];
    uint32_t mid[8]; // SHA-256 state after the key's fixed first block
} auth_hs_key_t;

// A signature in memory.  A small device may not have its 17 KB in one block, so it can lie in pieces of at most 1,248
// bytes, which follow one another.
typedef struct {
    uint8_t* piece[AUTH_HS_PIECES];
} auth_hs_sig_t;

size_t auth_hs_piece_len(size_t piece);
// The pieces of a signature that does lie in one block
void auth_hs_whole(uint8_t sig[AUTH_HS_SIG_LEN], auth_hs_sig_t* pieces);
// 'len' bytes of a signature from byte 'from' on
void auth_hs_read(const auth_hs_sig_t* sig, size_t from, size_t len, uint8_t* out);

// Key from 32 secret bytes (a hardened BIP32 private key); computes the root.
void auth_hs_key(const uint8_t secret[32], auth_hs_key_t* key);
void auth_hs_public(const auth_hs_key_t* key, uint8_t pk[AUTH_HS_PK_LEN]);

// The randomizer R of a signature that is made without a device, as in the standard, from 16 new random bytes
void auth_hs_random(
    const auth_hs_key_t* key, const uint8_t random[AUTH_HS_N], const uint8_t* msg, size_t len, uint8_t r[AUTH_HS_N]);
// With a device: its part of R, which it sends before it sees the computer's random bytes, and R from both
void auth_hs_device_part(const auth_hs_key_t* key, const uint8_t* msg, size_t msg_len,
    const uint8_t host_commitment[AUTH_HS_COMMITMENT_LEN], uint8_t rdev[AUTH_HS_N]);
void auth_hs_randomizer(
    const uint8_t rdev[AUTH_HS_N], const uint8_t host_entropy[AUTH_HS_ENTROPY_LEN], uint8_t r[AUTH_HS_N]);

void auth_hs_sign(
    const auth_hs_key_t* key, const uint8_t* msg, size_t len, const uint8_t r[AUTH_HS_N], const auth_hs_sig_t* sig);
// Called now and then while a signature is made: 'done' of 'of' steps of this run.  NULL if nobody wants to know
typedef struct {
    void (*step)(void* ctx, unsigned done, unsigned of);
    void* ctx;
} auth_hs_progress_t;

// Signing for real takes both of these, one after the other, with the same input, before a byte of the signature is given
// out.  A wrong bit while a tree is computed has a one-time key sign a wrong root, and beside a good signature by the same key
// that gives away enough to forge others.  The first checks what it made.  That misses a wrong bit on the side of the tree
// that goes into the signature as its path, so the second makes it again and compares.  If either finds something wrong it
// wipes the signature and returns false.  'digest' is for the second.
bool auth_hs_sign_first(const auth_hs_key_t* key, const uint8_t pk[AUTH_HS_PK_LEN], const uint8_t* msg, size_t len,
    const uint8_t r[AUTH_HS_N], const auth_hs_sig_t* sig, uint8_t digest[32], const auth_hs_progress_t* progress);
bool auth_hs_sign_again(const auth_hs_key_t* key, const uint8_t* msg, size_t len, const uint8_t r[AUTH_HS_N],
    const auth_hs_sig_t* sig, const uint8_t digest[32], const auth_hs_progress_t* progress);
void auth_hs_wipe(const auth_hs_sig_t* sig);

bool auth_hs_verify(
    const uint8_t pk[AUTH_HS_PK_LEN], const uint8_t* msg, size_t len, const uint8_t* sig, size_t sig_len);
bool auth_hs_verify_pieces(const uint8_t pk[AUTH_HS_PK_LEN], const uint8_t* msg, size_t len, const auth_hs_sig_t* sig);

// For the tests against NIST's examples: a key from its three seeds, and the two algorithms that the standard calls
// internal, which take the bytes to sign as they are
void auth_hs_key_from_seeds(const uint8_t sk_seed[AUTH_HS_N], const uint8_t sk_prf[AUTH_HS_N],
    const uint8_t pk_seed[AUTH_HS_N], auth_hs_key_t* key);
void auth_hs_sign_internal(
    const auth_hs_key_t* key, const uint8_t* m, size_t len, const uint8_t r[AUTH_HS_N], const auth_hs_sig_t* sig);
bool auth_hs_verify_internal(
    const uint8_t pk[AUTH_HS_PK_LEN], const uint8_t* m, size_t len, const uint8_t* sig, size_t sig_len);

#if defined(CONFIG_LIBJADE) || defined(ALLODIAL_TESTS)
// Only for tests, and in no firmware: the tree whose count from now this is gets one wrong bit, once, in the leaf that signs
// or in the one beside it.  The few-time trees count too, so one run has AUTH_HS_TREES of them.  0: none
#define AUTH_HS_TREES 55
extern uint32_t auth_hs_fault_in;
extern bool auth_hs_fault_beside;
#endif

// Plain SHA-256, also used by the tests
void auth_hs_sha256(const uint8_t* data, size_t len, uint8_t out[32]);

#endif

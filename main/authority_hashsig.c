// SLH-DSA-SHA2-128f (FIPS 205).  See authority_hashsig.h; host/authority/hashsig.py is the reference and
// explains the parameters.
#include "authority_hashsig.h"

#include <string.h>

#define N AUTH_HS_N
#define H 66
#define D 22
#define HP 3
#define K 33
#define A 6
#define W 16
#define L1 32
#define L2 3
#define L (L1 + L2)
#define MD_LEN 25
#define TREE_LEN 8
#define FEW_LEN ((A + 1) * N) // one few-time tree in a signature: the secret and its path
#define LAYER_LEN ((L + HP) * N) // one layer: the one-time signature and the path of its key
#define FEW_IN_PIECE 11
#define LAYERS_IN_PIECE 2
#define FEW_PIECES (K / FEW_IN_PIECE)
#define LEAVES (1u << HP)

enum { hs_WOTS_HASH, hs_WOTS_PK, hs_TREE, hs_FORS_TREE, hs_FORS_ROOTS, hs_WOTS_PRF, hs_FORS_PRF };

_Static_assert(N + K * FEW_LEN + D * LAYER_LEN == AUTH_HS_SIG_LEN, "signature length");
_Static_assert(HP * D == H, "layers");
_Static_assert(K * A <= MD_LEN * 8 && H - HP <= TREE_LEN * 8, "message digest");
_Static_assert(FEW_PIECES * FEW_IN_PIECE == K && FEW_PIECES + D / LAYERS_IN_PIECE == AUTH_HS_PIECES, "pieces");

// -- SHA-256 ------------------------------------------------------------------

typedef struct {
    uint32_t s[8];
    uint8_t buf[64];
    size_t blen;
    uint64_t total;
} hs_sha_t;

static const uint32_t hs_K256[64] = { 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7,
    0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
    0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c,
    0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };

static const uint32_t hs_IV[8]
    = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };

#define hs_ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void hs_compress(uint32_t st[8], const uint8_t blk[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[4 * i] << 24) | ((uint32_t)blk[4 * i + 1] << 16) | ((uint32_t)blk[4 * i + 2] << 8)
            | blk[4 * i + 3];
    }
    for (int i = 16; i < 64; i++) {
        const uint32_t s0 = hs_ROR(w[i - 15], 7) ^ hs_ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const uint32_t s1 = hs_ROR(w[i - 2], 17) ^ hs_ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3], e = st[4], f = st[5], g = st[6], h = st[7];
    for (int i = 0; i < 64; i++) {
        const uint32_t t1 = h + (hs_ROR(e, 6) ^ hs_ROR(e, 11) ^ hs_ROR(e, 25)) + ((e & f) ^ (~e & g)) + hs_K256[i] + w[i];
        const uint32_t t2 = (hs_ROR(a, 2) ^ hs_ROR(a, 13) ^ hs_ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    st[0] += a;
    st[1] += b;
    st[2] += c;
    st[3] += d;
    st[4] += e;
    st[5] += f;
    st[6] += g;
    st[7] += h;
}

static void hs_sha_init(hs_sha_t* c)
{
    memcpy(c->s, hs_IV, sizeof(hs_IV));
    c->blen = 0;
    c->total = 0;
}

static void hs_sha_update(hs_sha_t* c, const uint8_t* d, size_t n)
{
    c->total += n;
    while (n) {
        const size_t take = (64 - c->blen < n) ? 64 - c->blen : n;
        memcpy(c->buf + c->blen, d, take);
        c->blen += take;
        d += take;
        n -= take;
        if (c->blen == 64) {
            hs_compress(c->s, c->buf);
            c->blen = 0;
        }
    }
}

static void hs_sha_final(hs_sha_t* c, uint8_t out[32])
{
    const uint64_t bits = c->total * 8;
    const uint8_t one = 0x80, zero = 0;
    hs_sha_update(c, &one, 1);
    while (c->blen != 56) {
        hs_sha_update(c, &zero, 1);
    }
    uint8_t len[8];
    for (int i = 0; i < 8; i++) {
        len[i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    hs_sha_update(c, len, 8);
    for (int i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(c->s[i] >> 24);
        out[4 * i + 1] = (uint8_t)(c->s[i] >> 16);
        out[4 * i + 2] = (uint8_t)(c->s[i] >> 8);
        out[4 * i + 3] = (uint8_t)c->s[i];
    }
}

void auth_hs_sha256(const uint8_t* data, size_t len, uint8_t out[32])
{
    hs_sha_t c;
    hs_sha_init(&c);
    hs_sha_update(&c, data, len);
    hs_sha_final(&c, out);
}

static void hs_wipe(void* p, size_t len)
{
    volatile uint8_t* b = p;
    while (len--) {
        *b++ = 0;
    }
}

// Whatever takes a secret calls this last.  What it called has left one-time secrets and parts of the key on the stack below, and
// they'd stay there until something else happens to write over them.  What it called must not be inlined, since this can't reach
// the frame of the one who calls it.  Signing goes about 3,700 bytes deep on an ESP32, by the compiler's own figures.
#define HS_NOINLINE __attribute__((noinline))
#ifdef ESP_PLATFORM
#define HS_STACK 3840
#else
#define HS_STACK 8192
#endif
static HS_NOINLINE void hs_wipe_stack(void)
{
    uint8_t below[HS_STACK];
    hs_wipe(below, sizeof(below));
}

static void hs_tagged_init(hs_sha_t* c, const char* tag)
{
    uint8_t t[32];
    auth_hs_sha256((const uint8_t*)tag, strlen(tag), t);
    hs_sha_init(c);
    hs_sha_update(c, t, 32);
    hs_sha_update(c, t, 32);
}

// -- the hashes of the standard (section 11.2.1) ---------------------------------

typedef struct {
    uint32_t mid[8];
} hs_ctx_t;

// The first block is the same in every hash of a key
static void hs_ctx_from_seed(const uint8_t pk_seed[N], uint32_t mid[8])
{
    uint8_t blk[64] = { 0 };
    memcpy(blk, pk_seed, N);
    memcpy(mid, hs_IV, sizeof(hs_IV));
    hs_compress(mid, blk);
}

static void hs_adrs(uint8_t out[22], uint8_t layer, uint64_t tree, uint8_t typ, uint32_t kp, uint32_t c, uint32_t i)
{
    out[0] = layer;
    for (int b = 0; b < 8; b++) {
        out[1 + b] = (uint8_t)(tree >> (56 - 8 * b));
    }
    out[9] = typ;
    const uint32_t v[3] = { kp, c, i };
    for (int j = 0; j < 3; j++) {
        out[10 + 4 * j] = (uint8_t)(v[j] >> 24);
        out[11 + 4 * j] = (uint8_t)(v[j] >> 16);
        out[12 + 4 * j] = (uint8_t)(v[j] >> 8);
        out[13 + 4 * j] = (uint8_t)v[j];
    }
}

// F, H, T and PRF, which are one and the same with SHA-256
static void hs_thash(const hs_ctx_t* x, const uint8_t ad[22], const uint8_t* msg, size_t len, uint8_t out[N])
{
    hs_sha_t c;
    memcpy(c.s, x->mid, sizeof(c.s));
    c.blen = 0;
    c.total = 64;
    hs_sha_update(&c, ad, 22);
    hs_sha_update(&c, msg, len);
    uint8_t full[32];
    hs_sha_final(&c, full);
    memcpy(out, full, N);
}

static void hs_thash_at(const hs_ctx_t* x, uint8_t layer, uint64_t tree, uint8_t typ, uint32_t kp, uint32_t c, uint32_t i,
    const uint8_t* msg, size_t len, uint8_t out[N])
{
    uint8_t ad[22];
    hs_adrs(ad, layer, tree, typ, kp, c, i);
    hs_thash(x, ad, msg, len, out);
}

// -- one-time keys ------------------------------------------------------------

static void hs_digits(const uint8_t node[N], uint8_t d[L])
{
    unsigned csum = 0;
    for (int i = 0; i < N; i++) {
        d[2 * i] = node[i] >> 4;
        d[2 * i + 1] = node[i] & 15;
        csum += 2 * (W - 1) - d[2 * i] - d[2 * i + 1];
    }
    d[L1] = (uint8_t)(csum >> 8);
    d[L1 + 1] = (uint8_t)((csum >> 4) & 15);
    d[L1 + 2] = (uint8_t)(csum & 15);
}

static void hs_chain(const hs_ctx_t* x, uint8_t v[N], unsigned start, unsigned steps, uint8_t layer, uint64_t tree,
    uint32_t kp, uint32_t c)
{
    for (unsigned s = start; s < start + steps; s++) {
        uint8_t next[N];
        hs_thash_at(x, layer, tree, hs_WOTS_HASH, kp, c, s, v, N, next);
        memcpy(v, next, N);
    }
}

static void hs_wots_secret(
    const auth_hs_key_t* k, const hs_ctx_t* x, uint8_t layer, uint64_t tree, uint32_t kp, uint32_t c, uint8_t out[N])
{
    hs_thash_at(x, layer, tree, hs_WOTS_PRF, kp, c, 0, k->sk_seed, N, out);
}

static void hs_wots_pk(const auth_hs_key_t* k, const hs_ctx_t* x, uint8_t layer, uint64_t tree, uint32_t kp, uint8_t out[N])
{
    uint8_t tips[L * N];
    for (uint32_t c = 0; c < L; c++) {
        hs_wots_secret(k, x, layer, tree, kp, c, tips + N * c);
        hs_chain(x, tips + N * c, 0, W - 1, layer, tree, kp, c);
    }
    hs_thash_at(x, layer, tree, hs_WOTS_PK, kp, 0, 0, tips, sizeof(tips), out);
}

static void hs_wots_sign(const auth_hs_key_t* k, const hs_ctx_t* x, const uint8_t msg[N], uint8_t layer, uint64_t tree,
    uint32_t kp, uint8_t* out)
{
    uint8_t d[L];
    hs_digits(msg, d);
    for (uint32_t c = 0; c < L; c++) {
        hs_wots_secret(k, x, layer, tree, kp, c, out + N * c);
        hs_chain(x, out + N * c, 0, d[c], layer, tree, kp, c);
    }
}

static void hs_wots_pk_from_sig(
    const hs_ctx_t* x, const uint8_t* sig, const uint8_t msg[N], uint8_t layer, uint64_t tree, uint32_t kp, uint8_t out[N])
{
    uint8_t d[L], tips[L * N];
    hs_digits(msg, d);
    for (uint32_t c = 0; c < L; c++) {
        memcpy(tips + N * c, sig + N * c, N);
        hs_chain(x, tips + N * c, d[c], W - 1 - d[c], layer, tree, kp, c);
    }
    hs_thash_at(x, layer, tree, hs_WOTS_PK, kp, 0, 0, tips, sizeof(tips), out);
}

#if defined(CONFIG_LIBJADE) || defined(ALLODIAL_TESTS)
uint32_t auth_hs_fault_in = 0;
bool auth_hs_fault_beside = false;
static void hs_fault(uint8_t nodes[][N], const uint32_t leaf)
{
    if (auth_hs_fault_in && --auth_hs_fault_in == 0) {
        nodes[auth_hs_fault_beside ? leaf ^ 1 : leaf][0] ^= 1;
    }
}
#else
#define hs_fault(nodes, leaf) ((void)0)
#endif

// A layer's tree: its root, and the authentication path for one leaf
static HS_NOINLINE void hs_layer_tree(const auth_hs_key_t* k, const hs_ctx_t* x, uint8_t layer, uint64_t tree, uint32_t leaf,
    uint8_t* auth, uint8_t root[N])
{
    uint8_t nodes[LEAVES][N];
    for (uint32_t i = 0; i < LEAVES; i++) {
        hs_wots_pk(k, x, layer, tree, i, nodes[i]);
    }
    if (auth) {
        hs_fault(nodes, leaf);
    }
    for (uint32_t h = 0, count = LEAVES; h < HP; h++, count /= 2) {
        if (auth) {
            memcpy(auth + N * h, nodes[(leaf >> h) ^ 1], N);
        }
        for (uint32_t i = 0; i < count / 2; i++) {
            uint8_t pair[2 * N];
            memcpy(pair, nodes[2 * i], N);
            memcpy(pair + N, nodes[2 * i + 1], N);
            hs_thash_at(x, layer, tree, hs_TREE, 0, h + 1, i, pair, sizeof(pair), nodes[i]);
        }
    }
    memcpy(root, nodes[0], N);
}

static void hs_root_from_path(const hs_ctx_t* x, uint8_t node[N], const uint8_t* path, uint8_t layer, uint64_t tree,
    uint32_t leaf)
{
    uint32_t idx = leaf;
    for (uint32_t h = 0; h < HP; h++) {
        uint8_t pair[2 * N];
        if ((idx & 1) == 0) {
            memcpy(pair, node, N);
            memcpy(pair + N, path + N * h, N);
        } else {
            memcpy(pair, path + N * h, N);
            memcpy(pair + N, node, N);
        }
        idx >>= 1;
        hs_thash_at(x, layer, tree, hs_TREE, 0, h + 1, idx, pair, sizeof(pair), node);
    }
}

// -- the places in a signature ----------------------------------------------------

size_t auth_hs_piece_len(const size_t piece)
{
    return piece ? (piece < FEW_PIECES ? FEW_IN_PIECE * FEW_LEN : LAYERS_IN_PIECE * LAYER_LEN) : N + FEW_IN_PIECE * FEW_LEN;
}

void auth_hs_whole(uint8_t sig[AUTH_HS_SIG_LEN], auth_hs_sig_t* pieces)
{
    for (size_t i = 0; i < AUTH_HS_PIECES; i++) {
        pieces->piece[i] = sig;
        sig += auth_hs_piece_len(i);
    }
}

void auth_hs_read(const auth_hs_sig_t* sig, size_t from, size_t len, uint8_t* out)
{
    for (size_t i = 0; i < AUTH_HS_PIECES && len; i++) {
        const size_t have = auth_hs_piece_len(i);
        if (from < have) {
            const size_t take = have - from < len ? have - from : len;
            memcpy(out, sig->piece[i] + from, take);
            out += take;
            len -= take;
            from = 0;
        } else {
            from -= have;
        }
    }
}

static uint8_t* hs_few_at(const auth_hs_sig_t* sig, const uint32_t t)
{
    return sig->piece[t / FEW_IN_PIECE] + (t < FEW_IN_PIECE ? N : 0) + (t % FEW_IN_PIECE) * FEW_LEN;
}

static uint8_t* hs_layer_at(const auth_hs_sig_t* sig, const unsigned layer)
{
    return sig->piece[FEW_PIECES + layer / LAYERS_IN_PIECE] + (layer % LAYERS_IN_PIECE) * LAYER_LEN;
}

// -- few-time layer -------------------------------------------------------------

static uint32_t hs_fors_index(const uint8_t md[MD_LEN], uint32_t t)
{
    uint32_t v = 0;
    for (uint32_t b = 0; b < A; b++) {
        const uint32_t j = A * t + b;
        v = (v << 1) | ((md[j / 8] >> (7 - j % 8)) & 1);
    }
    return v;
}

static void hs_fors_sign(const auth_hs_key_t* k, const hs_ctx_t* x, const uint8_t md[MD_LEN], uint64_t tree,
    uint32_t kp, const auth_hs_sig_t* sig, uint8_t roots[K * N])
{
    for (uint32_t t = 0; t < K; t++) {
        const uint32_t leaf = hs_fors_index(md, t);
        const uint32_t base = t << A;
        uint8_t* const out = hs_few_at(sig, t);
        uint8_t nodes[1u << A][N];
        for (uint32_t i = 0; i < (1u << A); i++) {
            uint8_t s[N];
            hs_thash_at(x, 0, tree, hs_FORS_PRF, kp, 0, base + i, k->sk_seed, N, s);
            if (i == leaf) {
                memcpy(out, s, N);
            }
            hs_thash_at(x, 0, tree, hs_FORS_TREE, kp, 0, base + i, s, N, nodes[i]);
        }
        hs_fault(nodes, leaf);
        for (uint32_t h = 0, count = 1u << A; h < A; h++, count /= 2) {
            memcpy(out + N * (h + 1), nodes[(leaf >> h) ^ 1], N);
            for (uint32_t i = 0; i < count / 2; i++) {
                uint8_t pair[2 * N];
                memcpy(pair, nodes[2 * i], N);
                memcpy(pair + N, nodes[2 * i + 1], N);
                hs_thash_at(x, 0, tree, hs_FORS_TREE, kp, h + 1, (base >> (h + 1)) + i, pair, sizeof(pair), nodes[i]);
            }
        }
        memcpy(roots + N * t, nodes[0], N);
    }
}

static void hs_fors_pk_from_sig(
    const hs_ctx_t* x, const auth_hs_sig_t* sig, const uint8_t md[MD_LEN], uint64_t tree, uint32_t kp, uint8_t out[N])
{
    uint8_t roots[K * N];
    for (uint32_t t = 0; t < K; t++) {
        const uint8_t* part = hs_few_at(sig, t);
        uint32_t idx = (t << A) + hs_fors_index(md, t);
        uint8_t node[N];
        hs_thash_at(x, 0, tree, hs_FORS_TREE, kp, 0, idx, part, N, node);
        for (uint32_t h = 0; h < A; h++) {
            uint8_t pair[2 * N];
            if (((idx >> h) & 1) == 0) {
                memcpy(pair, node, N);
                memcpy(pair + N, part + N * (h + 1), N);
            } else {
                memcpy(pair, part + N * (h + 1), N);
                memcpy(pair + N, node, N);
            }
            hs_thash_at(x, 0, tree, hs_FORS_TREE, kp, h + 1, idx >> (h + 1), pair, sizeof(pair), node);
        }
        memcpy(roots + N * t, node, N);
    }
    hs_thash_at(x, 0, tree, hs_FORS_ROOTS, kp, 0, 0, roots, sizeof(roots), out);
}

// -- keys and messages -------------------------------------------------------------

static HS_NOINLINE void hs_tagged16(const char* tag, const uint8_t* a, size_t al, const uint8_t* b, size_t bl, const uint8_t* c,
    size_t cl, uint8_t* out, size_t outlen)
{
    hs_sha_t s;
    uint8_t full[32];
    hs_tagged_init(&s, tag);
    hs_sha_update(&s, a, al);
    if (b) {
        hs_sha_update(&s, b, bl);
    }
    if (c) {
        hs_sha_update(&s, c, cl);
    }
    hs_sha_final(&s, full);
    memcpy(out, full, outlen);
}

void auth_hs_key_from_seeds(
    const uint8_t sk_seed[N], const uint8_t sk_prf[N], const uint8_t pk_seed[N], auth_hs_key_t* key)
{
    memcpy(key->sk_seed, sk_seed, N);
    memcpy(key->sk_prf, sk_prf, N);
    memcpy(key->pk_seed, pk_seed, N);
    hs_ctx_from_seed(key->pk_seed, key->mid);
    hs_ctx_t x;
    memcpy(x.mid, key->mid, sizeof(x.mid));
    hs_layer_tree(key, &x, D - 1, 0, 0, NULL, key->root);
    hs_wipe_stack();
}

void auth_hs_key(const uint8_t secret[32], auth_hs_key_t* key)
{
    uint8_t seeds[3][N];
    hs_tagged16("authority/v0/slh-dsa/sk-seed", secret, 32, NULL, 0, NULL, 0, seeds[0], N);
    hs_tagged16("authority/v0/slh-dsa/sk-prf", secret, 32, NULL, 0, NULL, 0, seeds[1], N);
    hs_tagged16("authority/v0/slh-dsa/pk-seed", secret, 32, NULL, 0, NULL, 0, seeds[2], N);
    auth_hs_key_from_seeds(seeds[0], seeds[1], seeds[2], key);
    hs_wipe(seeds, sizeof(seeds));
    hs_wipe_stack();
}

void auth_hs_public(const auth_hs_key_t* key, uint8_t pk[AUTH_HS_PK_LEN])
{
    memcpy(pk, key->pk_seed, N);
    memcpy(pk + N, key->root, N);
}

void auth_hs_device_part(const auth_hs_key_t* key, const uint8_t* msg, size_t msg_len,
    const uint8_t host_commitment[AUTH_HS_COMMITMENT_LEN], uint8_t rdev[AUTH_HS_N])
{
    hs_tagged16("authority/v0/slh-dsa/device-part", key->sk_prf, N, host_commitment, AUTH_HS_COMMITMENT_LEN, msg, msg_len,
        rdev, N);
    hs_wipe_stack();
}

void auth_hs_randomizer(
    const uint8_t rdev[AUTH_HS_N], const uint8_t host_entropy[AUTH_HS_ENTROPY_LEN], uint8_t r[AUTH_HS_N])
{
    hs_tagged16("authority/v0/slh-dsa/randomizer", rdev, N, host_entropy, AUTH_HS_ENTROPY_LEN, NULL, 0, r, N);
}

// What is signed for a message: the pure kind with an empty context puts two zero bytes in front of it
static const uint8_t hs_PURE[2] = { 0, 0 };

void auth_hs_random(const auth_hs_key_t* key, const uint8_t random[N], const uint8_t* msg, const size_t len, uint8_t r[N])
{
    // PRF_msg, which is HMAC-SHA-256
    uint8_t pad[64], full[32];
    hs_sha_t s;
    memset(pad, 0x36, sizeof(pad));
    for (int i = 0; i < N; i++) {
        pad[i] ^= key->sk_prf[i];
    }
    hs_sha_init(&s);
    hs_sha_update(&s, pad, sizeof(pad));
    hs_sha_update(&s, random, N);
    hs_sha_update(&s, hs_PURE, sizeof(hs_PURE));
    hs_sha_update(&s, msg, len);
    hs_sha_final(&s, full);
    for (int i = 0; i < 64; i++) {
        pad[i] ^= 0x36 ^ 0x5c;
    }
    hs_sha_init(&s);
    hs_sha_update(&s, pad, sizeof(pad));
    hs_sha_update(&s, full, sizeof(full));
    hs_sha_final(&s, full);
    memcpy(r, full, N);
    hs_wipe(pad, sizeof(pad));
    hs_wipe(&s, sizeof(s));
    hs_wipe(full, sizeof(full));
    hs_wipe_stack();
}

// H_msg: the digest for the few-time layer, and the tree and the leaf at the bottom that sign it
static void hs_h_msg(const uint8_t r[N], const uint8_t pk[AUTH_HS_PK_LEN], const bool pure, const uint8_t* msg,
    const size_t len, uint8_t md[MD_LEN], uint64_t* tree, uint32_t* leaf)
{
    uint8_t inner[32], out[64];
    hs_sha_t s;
    hs_sha_init(&s);
    hs_sha_update(&s, r, N);
    hs_sha_update(&s, pk, AUTH_HS_PK_LEN);
    if (pure) {
        hs_sha_update(&s, hs_PURE, sizeof(hs_PURE));
    }
    hs_sha_update(&s, msg, len);
    hs_sha_final(&s, inner);
    for (uint8_t i = 0; i < 2; i++) { // MGF1
        const uint8_t count[4] = { 0, 0, 0, i };
        hs_sha_init(&s);
        hs_sha_update(&s, r, N);
        hs_sha_update(&s, pk, N);
        hs_sha_update(&s, inner, sizeof(inner));
        hs_sha_update(&s, count, sizeof(count));
        hs_sha_final(&s, out + 32 * i);
    }
    memcpy(md, out, MD_LEN);
    uint64_t t = 0;
    for (int i = 0; i < TREE_LEN; i++) {
        t = (t << 8) | out[MD_LEN + i];
    }
    *tree = t & (((uint64_t)1 << (H - HP)) - 1);
    *leaf = out[MD_LEN + TREE_LEN] & (LEAVES - 1);
}

// The hypertree in two halves that share nothing but the signature buffer,
// whose regions they write are disjoint.  Low: the few-time layer, the trees
// of layers 0..SPLIT-1 and the one-time signatures of layers 0..SPLIT.  High:
// the trees of layers SPLIT..D-1 and the one-time signatures above SPLIT.
// The second needs nothing from the first, so a two-core device runs them at
// once; elsewhere they run one after the other.  Same bytes either way.
#define SPLIT 10
#define HS_STEPS (D + 1) // each layer's tree, and the few-time layer

typedef struct {
    const auth_hs_key_t* key;
    hs_ctx_t x;
    const uint8_t* md;
    uint64_t tree;
    uint32_t leaf;
    const auth_hs_sig_t* sig;
    uint8_t roots[D][N];
    const auth_hs_progress_t* progress;
    unsigned done, of; // steps of the task that asked: all of them, or only the low half if the other core has the rest
} hs_job_t;

static void hs_step(hs_job_t* j)
{
    if (j->progress) {
        j->progress->step(j->progress->ctx, ++j->done, j->of);
    }
}

static void hs_layer_index(const hs_job_t* j, unsigned layer, uint64_t* tree, uint32_t* leaf)
{
    *leaf = layer ? (uint32_t)((j->tree >> (HP * (layer - 1))) & (LEAVES - 1)) : j->leaf;
    *tree = j->tree >> (HP * layer);
}

static void hs_build(hs_job_t* j, unsigned layer)
{
    uint64_t t;
    uint32_t lf;
    hs_layer_index(j, layer, &t, &lf);
    hs_layer_tree(j->key, &j->x, (uint8_t)layer, t, lf, hs_layer_at(j->sig, layer) + L * N, j->roots[layer]);
}

static void hs_wots_at(hs_job_t* j, unsigned layer, const uint8_t node[N])
{
    uint64_t t;
    uint32_t lf;
    hs_layer_index(j, layer, &t, &lf);
    hs_wots_sign(j->key, &j->x, node, (uint8_t)layer, t, lf, hs_layer_at(j->sig, layer));
}

static void hs_high(hs_job_t* j)
{
    for (unsigned layer = SPLIT; layer < D; layer++) {
        hs_build(j, layer);
        if (j->of == HS_STEPS) {
            hs_step(j);
        }
    }
    for (unsigned layer = SPLIT + 1; layer < D; layer++) {
        hs_wots_at(j, layer, j->roots[layer - 1]);
    }
}

static void hs_low(hs_job_t* j)
{
    uint8_t froots[K * N], node[N];
    hs_fors_sign(j->key, &j->x, j->md, j->tree, j->leaf, j->sig, froots);
    hs_thash_at(&j->x, 0, j->tree, hs_FORS_ROOTS, j->leaf, 0, 0, froots, sizeof(froots), node);
    hs_step(j);
    for (unsigned layer = 0; layer < SPLIT; layer++) {
        hs_build(j, layer);
        hs_step(j);
    }
    hs_wots_at(j, 0, node);
    for (unsigned layer = 1; layer <= SPLIT; layer++) {
        hs_wots_at(j, layer, j->roots[layer - 1]);
    }
}

#if defined(ESP_PLATFORM) && !defined(CONFIG_LIBJADE) && !defined(CONFIG_FREERTOS_UNICORE)
#include <esp_heap_caps.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <freertos/task.h>

#define HS_HELPER_STACK 4096

typedef struct {
    hs_job_t* job;
    SemaphoreHandle_t done;
} hs_helper_t;

static void hs_helper(void* arg)
{
    hs_helper_t* h = arg;
    hs_high(h->job);
    xSemaphoreGive(h->done);
    vTaskSuspend(NULL); // deleted by the signing task, which then wipes this stack
}

static void hs_run(hs_job_t* j)
{
    // Own stack and task block, so the one-time secrets left on the stack
    // are wiped before the memory goes back to the heap
    StackType_t* stack = heap_caps_malloc(HS_HELPER_STACK, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    StaticTask_t* tcb = heap_caps_malloc(sizeof(StaticTask_t), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    SemaphoreHandle_t done = xSemaphoreCreateBinary();
    hs_helper_t h = { .job = j, .done = done };
    TaskHandle_t t = NULL;
    j->of = SPLIT + 1;
    if (stack && tcb && done) {
        t = xTaskCreateStaticPinnedToCore(hs_helper, "hashsig", HS_HELPER_STACK, &h,
            uxTaskPriorityGet(NULL), stack, tcb, 1 - xPortGetCoreID());
    }
    if (!t) {
        j->of = HS_STEPS;
    }
    hs_low(j);
    if (t) {
        xSemaphoreTake(done, portMAX_DELAY);
        while (eTaskGetState(t) != eSuspended) {
            vTaskDelay(1);
        }
        vTaskDelete(t);
    } else {
        hs_high(j); // no second task: same work on this core
    }
    if (done) {
        vSemaphoreDelete(done);
    }
    if (stack) {
        memset(stack, 0, HS_HELPER_STACK);
    }
    free(stack);
    free(tcb);
}
#else
static void hs_run(hs_job_t* j)
{
    j->of = HS_STEPS;
    hs_low(j);
    hs_high(j);
}
#endif

static HS_NOINLINE void hs_sign(const auth_hs_key_t* key, const bool pure, const uint8_t* msg, const size_t len, const uint8_t r[N],
    const auth_hs_sig_t* sig, const auth_hs_progress_t* progress)
{
    hs_job_t j = { .key = key, .sig = sig, .progress = progress };
    memcpy(j.x.mid, key->mid, sizeof(j.x.mid));
    uint8_t pk[AUTH_HS_PK_LEN], md[MD_LEN];
    auth_hs_public(key, pk);
    hs_h_msg(r, pk, pure, msg, len, md, &j.tree, &j.leaf);
    j.md = md;
    memcpy(sig->piece[0], r, N);
    hs_run(&j);
}

void auth_hs_sign(const auth_hs_key_t* key, const uint8_t* msg, const size_t len, const uint8_t r[N], const auth_hs_sig_t* sig)
{
    hs_sign(key, true, msg, len, r, sig, NULL);
    hs_wipe_stack();
}

void auth_hs_sign_internal(
    const auth_hs_key_t* key, const uint8_t* m, const size_t len, const uint8_t r[N], const auth_hs_sig_t* sig)
{
    hs_sign(key, false, m, len, r, sig, NULL);
    hs_wipe_stack();
}

static bool hs_verify(
    const uint8_t pk[AUTH_HS_PK_LEN], const bool pure, const uint8_t* msg, const size_t len, const auth_hs_sig_t* sig)
{
    hs_ctx_t x;
    hs_ctx_from_seed(pk, x.mid);
    uint8_t md[MD_LEN], node[N];
    uint64_t tree;
    uint32_t leaf;
    hs_h_msg(sig->piece[0], pk, pure, msg, len, md, &tree, &leaf);
    hs_fors_pk_from_sig(&x, sig, md, tree, leaf, node);
    for (uint8_t layer = 0; layer < D; layer++) {
        const uint8_t* const in = hs_layer_at(sig, layer);
        hs_wots_pk_from_sig(&x, in, node, layer, tree, leaf, node);
        hs_root_from_path(&x, node, in + L * N, layer, tree, leaf);
        leaf = (uint32_t)(tree & (LEAVES - 1));
        tree >>= HP;
    }
    return memcmp(node, pk + N, N) == 0;
}

bool auth_hs_verify_pieces(
    const uint8_t pk[AUTH_HS_PK_LEN], const uint8_t* msg, const size_t len, const auth_hs_sig_t* sig)
{
    return hs_verify(pk, true, msg, len, sig);
}

void auth_hs_wipe(const auth_hs_sig_t* sig)
{
    for (size_t i = 0; i < AUTH_HS_PIECES; ++i) {
        if (sig->piece[i]) {
            hs_wipe(sig->piece[i], auth_hs_piece_len(i));
        }
    }
}

static void hs_digest(const auth_hs_sig_t* sig, uint8_t digest[32])
{
    hs_sha_t c;
    hs_sha_init(&c);
    for (size_t i = 0; i < AUTH_HS_PIECES; ++i) {
        hs_sha_update(&c, sig->piece[i], auth_hs_piece_len(i));
    }
    hs_sha_final(&c, digest);
}

bool auth_hs_sign_first(const auth_hs_key_t* key, const uint8_t pk[AUTH_HS_PK_LEN], const uint8_t* msg, const size_t len,
    const uint8_t r[N], const auth_hs_sig_t* sig, uint8_t digest[32], const auth_hs_progress_t* progress)
{
    hs_sign(key, true, msg, len, r, sig, progress);
    hs_wipe_stack();
    hs_digest(sig, digest);
    if (hs_verify(pk, true, msg, len, sig)) {
        return true;
    }
    auth_hs_wipe(sig);
    return false;
}

bool auth_hs_sign_again(const auth_hs_key_t* key, const uint8_t* msg, const size_t len, const uint8_t r[N],
    const auth_hs_sig_t* sig, const uint8_t digest[32], const auth_hs_progress_t* progress)
{
    uint8_t now[32];
    auth_hs_wipe(sig); // so that what was there can't pass for the second one
    hs_sign(key, true, msg, len, r, sig, progress);
    hs_wipe_stack();
    hs_digest(sig, now);
    if (memcmp(now, digest, sizeof(now)) == 0) {
        return true;
    }
    auth_hs_wipe(sig);
    return false;
}

static bool hs_verify_whole(const uint8_t pk[AUTH_HS_PK_LEN], const bool pure, const uint8_t* msg, const size_t len,
    const uint8_t* sig, const size_t sig_len)
{
    if (!pk || !sig || sig_len != AUTH_HS_SIG_LEN || (!msg && len)) {
        return false;
    }
    auth_hs_sig_t pieces;
    auth_hs_whole((uint8_t*)sig, &pieces); // nothing below writes to it
    return hs_verify(pk, pure, msg, len, &pieces);
}

bool auth_hs_verify(
    const uint8_t pk[AUTH_HS_PK_LEN], const uint8_t* msg, const size_t len, const uint8_t* sig, const size_t sig_len)
{
    return hs_verify_whole(pk, true, msg, len, sig, sig_len);
}

bool auth_hs_verify_internal(
    const uint8_t pk[AUTH_HS_PK_LEN], const uint8_t* m, const size_t len, const uint8_t* sig, const size_t sig_len)
{
    return hs_verify_whole(pk, false, m, len, sig, sig_len);
}

#undef N
#undef H
#undef D
#undef HP
#undef K
#undef A
#undef W
#undef L1
#undef L2
#undef L
#undef MD_LEN
#undef TREE_LEN
#undef FEW_LEN
#undef LAYER_LEN
#undef FEW_IN_PIECE
#undef LAYERS_IN_PIECE
#undef FEW_PIECES
#undef LEAVES
#undef SPLIT
#undef HS_HELPER_STACK
#undef HS_STACK
#undef HS_NOINLINE
#undef hs_ROR

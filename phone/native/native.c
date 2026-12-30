// What Java has no good way to do: adding to a secret key in constant time and signing with it (libsecp256k1), the
// hash-based signatures (the device's own code, main/authority_hashsig.c), and reading QR codes (the device's own reader,
// components/k_quirc).
#include <jni.h>
#include <stdlib.h>
#include <string.h>

#include <k_quirc.h>
#include <secp256k1.h>
#include <secp256k1_ecdh.h>
#include <secp256k1_schnorrsig.h>

#include "authority_hashsig.h"

#define JAVA(type, name) JNIEXPORT type JNICALL Java_org_avilalabs_allodialkey_core_Native_##name

static void wipe(void* p, size_t n)
{
    memset(p, 0, n);
    __asm__ __volatile__("" : : "r"(p) : "memory");     // so that the compiler keeps it
}

JAVA(jboolean, tweakAdd)(JNIEnv* env, jclass c, jbyteArray key, jbyteArray tweak)
{
    unsigned char k[32], t[32];
    if (!key || !tweak || (*env)->GetArrayLength(env, key) != 32 || (*env)->GetArrayLength(env, tweak) != 32) {
        return JNI_FALSE;
    }
    (*env)->GetByteArrayRegion(env, key, 0, 32, (jbyte*)k);
    (*env)->GetByteArrayRegion(env, tweak, 0, 32, (jbyte*)t);
    const int ok = secp256k1_ec_seckey_tweak_add(secp256k1_context_static, k, t);
    if (!ok) {
        wipe(k, sizeof(k));
    }
    (*env)->SetByteArrayRegion(env, key, 0, 32, (const jbyte*)k);
    wipe(k, sizeof(k));
    wipe(t, sizeof(t));
    return ok ? JNI_TRUE : JNI_FALSE;
}

// The public key, compressed
JAVA(jbyteArray, point)(JNIEnv* env, jclass c, jbyteArray key, jbyteArray random)
{
    unsigned char k[32], r[32], out[33];
    size_t n = sizeof(out);
    if (!key || !random || (*env)->GetArrayLength(env, key) != 32 || (*env)->GetArrayLength(env, random) != 32) {
        return NULL;
    }
    secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    if (!ctx) {
        return NULL;
    }
    (*env)->GetByteArrayRegion(env, key, 0, 32, (jbyte*)k);
    (*env)->GetByteArrayRegion(env, random, 0, 32, (jbyte*)r);
    secp256k1_pubkey pub;
    const int ok = secp256k1_context_randomize(ctx, r) && secp256k1_ec_pubkey_create(ctx, &pub, k)
        && secp256k1_ec_pubkey_serialize(ctx, out, &n, &pub, SECP256K1_EC_COMPRESSED);
    wipe(k, sizeof(k));
    wipe(r, sizeof(r));
    secp256k1_context_destroy(ctx);
    jbyteArray made = ok ? (*env)->NewByteArray(env, sizeof(out)) : NULL;
    if (made) {
        (*env)->SetByteArrayRegion(env, made, 0, sizeof(out), (const jbyte*)out);
    }
    return made;
}

// SHA-256 of the compressed point that both sides can make: the key times the other one's public key
JAVA(jbyteArray, shared)(JNIEnv* env, jclass c, jbyteArray key, jbyteArray other, jbyteArray random)
{
    unsigned char k[32], r[32], o[33], out[32];
    if (!key || !other || !random || (*env)->GetArrayLength(env, key) != 32 || (*env)->GetArrayLength(env, other) != 33
        || (*env)->GetArrayLength(env, random) != 32) {
        return NULL;
    }
    secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    if (!ctx) {
        return NULL;
    }
    (*env)->GetByteArrayRegion(env, key, 0, 32, (jbyte*)k);
    (*env)->GetByteArrayRegion(env, other, 0, 33, (jbyte*)o);
    (*env)->GetByteArrayRegion(env, random, 0, 32, (jbyte*)r);
    secp256k1_pubkey pub;
    const int ok = secp256k1_context_randomize(ctx, r) && secp256k1_ec_pubkey_parse(ctx, &pub, o, sizeof(o))
        && secp256k1_ecdh(ctx, out, &pub, k, NULL, NULL);
    wipe(k, sizeof(k));
    wipe(r, sizeof(r));
    secp256k1_context_destroy(ctx);
    jbyteArray made = ok ? (*env)->NewByteArray(env, sizeof(out)) : NULL;
    if (made) {
        (*env)->SetByteArrayRegion(env, made, 0, sizeof(out), (const jbyte*)out);
    }
    wipe(out, sizeof(out));
    return made;
}

// A public key with a number times the generator added to it, or null
JAVA(jbyteArray, added)(JNIEnv* env, jclass c, jbyteArray point, jbyteArray tweak)
{
    unsigned char p[33], t[32];
    secp256k1_pubkey pub;
    size_t len = sizeof(p);
    if (!point || !tweak || (*env)->GetArrayLength(env, point) != 33 || (*env)->GetArrayLength(env, tweak) != 32) {
        return NULL;
    }
    (*env)->GetByteArrayRegion(env, point, 0, 33, (jbyte*)p);
    (*env)->GetByteArrayRegion(env, tweak, 0, 32, (jbyte*)t);
    if (!secp256k1_ec_pubkey_parse(secp256k1_context_static, &pub, p, sizeof(p))
        || !secp256k1_ec_pubkey_tweak_add(secp256k1_context_static, &pub, t)
        || !secp256k1_ec_pubkey_serialize(secp256k1_context_static, p, &len, &pub, SECP256K1_EC_COMPRESSED)) {
        return NULL;
    }
    jbyteArray made = (*env)->NewByteArray(env, sizeof(p));
    if (made) {
        (*env)->SetByteArrayRegion(env, made, 0, sizeof(p), (const jbyte*)p);
    }
    return made;
}

// BIP340
JAVA(jboolean, verify)(JNIEnv* env, jclass c, jbyteArray key, jbyteArray hash, jbyteArray signature)
{
    unsigned char k[32], h[32], s[64];
    secp256k1_xonly_pubkey pub;
    if (!key || !hash || !signature || (*env)->GetArrayLength(env, key) != 32 || (*env)->GetArrayLength(env, hash) != 32
        || (*env)->GetArrayLength(env, signature) != 64) {
        return JNI_FALSE;
    }
    (*env)->GetByteArrayRegion(env, key, 0, 32, (jbyte*)k);
    (*env)->GetByteArrayRegion(env, hash, 0, 32, (jbyte*)h);
    (*env)->GetByteArrayRegion(env, signature, 0, 64, (jbyte*)s);
    return secp256k1_xonly_pubkey_parse(secp256k1_context_static, &pub, k)
        && secp256k1_schnorrsig_verify(secp256k1_context_static, s, h, sizeof(h), &pub) ? JNI_TRUE : JNI_FALSE;
}

// 32 bytes of the public key and 64 of the signature, which is checked before it goes out
JAVA(jbyteArray, sign)(JNIEnv* env, jclass c, jbyteArray key, jbyteArray hash, jbyteArray random)
{
    unsigned char k[32], h[32], r[32], out[96];
    if (!key || !hash || !random || (*env)->GetArrayLength(env, key) != 32 || (*env)->GetArrayLength(env, hash) != 32
        || (*env)->GetArrayLength(env, random) != 32) {
        return NULL;
    }
    secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    if (!ctx) {
        return NULL;
    }
    (*env)->GetByteArrayRegion(env, key, 0, 32, (jbyte*)k);
    (*env)->GetByteArrayRegion(env, hash, 0, 32, (jbyte*)h);
    (*env)->GetByteArrayRegion(env, random, 0, 32, (jbyte*)r);
    secp256k1_keypair pair;
    secp256k1_xonly_pubkey pub;
    const int ok = secp256k1_context_randomize(ctx, r) && secp256k1_keypair_create(ctx, &pair, k)
        && secp256k1_keypair_xonly_pub(ctx, &pub, NULL, &pair) && secp256k1_xonly_pubkey_serialize(ctx, out, &pub)
        && secp256k1_schnorrsig_sign32(ctx, out + 32, h, &pair, r)
        && secp256k1_schnorrsig_verify(ctx, out + 32, h, sizeof(h), &pub);
    wipe(k, sizeof(k));
    wipe(r, sizeof(r));
    wipe(&pair, sizeof(pair));
    secp256k1_context_destroy(ctx);
    jbyteArray made = ok ? (*env)->NewByteArray(env, sizeof(out)) : NULL;
    if (made) {
        (*env)->SetByteArrayRegion(env, made, 0, sizeof(out), (const jbyte*)out);
    }
    return made;
}

JAVA(jbyteArray, hashKey)(JNIEnv* env, jclass c, jbyteArray secret)
{
    unsigned char s[32], pk[AUTH_HS_PK_LEN];
    if (!secret || (*env)->GetArrayLength(env, secret) != 32) {
        return NULL;
    }
    auth_hs_key_t key;
    (*env)->GetByteArrayRegion(env, secret, 0, 32, (jbyte*)s);
    auth_hs_key(s, &key);
    auth_hs_public(&key, pk);
    wipe(s, sizeof(s));
    wipe(&key, sizeof(key));
    jbyteArray made = (*env)->NewByteArray(env, sizeof(pk));
    if (made) {
        (*env)->SetByteArrayRegion(env, made, 0, sizeof(pk), (const jbyte*)pk);
    }
    return made;
}

// 32 bytes of the public key and the signature, which is checked before it goes out
JAVA(jbyteArray, hashSign)(JNIEnv* env, jclass c, jbyteArray secret, jbyteArray hash, jbyteArray random)
{
    unsigned char s[32], h[32], r[AUTH_HS_N];
    if (!secret || !hash || !random || (*env)->GetArrayLength(env, secret) != 32 || (*env)->GetArrayLength(env, hash) != 32
        || (*env)->GetArrayLength(env, random) != AUTH_HS_N) {
        return NULL;
    }
    unsigned char* out = malloc(AUTH_HS_PK_LEN + AUTH_HS_SIG_LEN);
    if (!out) {
        return NULL;
    }
    auth_hs_key_t key;
    (*env)->GetByteArrayRegion(env, secret, 0, 32, (jbyte*)s);
    (*env)->GetByteArrayRegion(env, hash, 0, 32, (jbyte*)h);
    (*env)->GetByteArrayRegion(env, random, 0, AUTH_HS_N, (jbyte*)r);
    auth_hs_key(s, &key);
    auth_hs_public(&key, out);
    unsigned char mixed[AUTH_HS_N], digest[32];
    auth_hs_sig_t pieces;
    auth_hs_random(&key, r, h, sizeof(h), mixed);
    auth_hs_whole(out + AUTH_HS_PK_LEN, &pieces);
    const bool right = auth_hs_sign_first(&key, out, h, sizeof(h), mixed, &pieces, digest, NULL)
        && auth_hs_sign_again(&key, h, sizeof(h), mixed, &pieces, digest, NULL);
    wipe(s, sizeof(s));
    wipe(&key, sizeof(key));
    jbyteArray made = right ? (*env)->NewByteArray(env, AUTH_HS_PK_LEN + AUTH_HS_SIG_LEN) : NULL;
    if (made) {
        (*env)->SetByteArrayRegion(env, made, 0, AUTH_HS_PK_LEN + AUTH_HS_SIG_LEN, (const jbyte*)out);
    }
    free(out);
    return made;
}

JAVA(jboolean, hashVerify)(JNIEnv* env, jclass c, jbyteArray key, jbyteArray hash, jbyteArray signature)
{
    unsigned char k[AUTH_HS_PK_LEN], h[32];
    if (!key || !hash || !signature || (*env)->GetArrayLength(env, key) != AUTH_HS_PK_LEN
        || (*env)->GetArrayLength(env, hash) != 32 || (*env)->GetArrayLength(env, signature) != AUTH_HS_SIG_LEN) {
        return JNI_FALSE;
    }
    (*env)->GetByteArrayRegion(env, key, 0, sizeof(k), (jbyte*)k);
    (*env)->GetByteArrayRegion(env, hash, 0, 32, (jbyte*)h);
    jbyte* s = (*env)->GetByteArrayElements(env, signature, NULL);
    if (!s) {
        return JNI_FALSE;
    }
    const bool ok = auth_hs_verify(k, h, sizeof(h), (const uint8_t*)s, AUTH_HS_SIG_LEN);
    (*env)->ReleaseByteArrayElements(env, signature, s, JNI_ABORT);
    return ok ? JNI_TRUE : JNI_FALSE;
}

#ifdef ALLODIAL_TESTS
// Only in the library that phone/test.sh makes: NIST's examples come with the three seeds of a key and with messages of any
// length, so they need the standard's internal functions
static unsigned char* bytes_of(JNIEnv* env, jbyteArray a, size_t* len)
{
    *len = (size_t)(*env)->GetArrayLength(env, a);
    unsigned char* out = malloc(*len + 1);
    if (out) {
        (*env)->GetByteArrayRegion(env, a, 0, (jsize)*len, (jbyte*)out);
    }
    return out;
}

// The public key, and with a message and a randomizer the signature behind it.  'seeds' is SK.seed, SK.prf and PK.seed.
JNIEXPORT jbyteArray JNICALL Java_org_avilalabs_allodialkey_core_Main_nistSign(JNIEnv* env, jclass c, jbyteArray seeds, jbyteArray message, jbyteArray r)
{
    unsigned char s[3 * AUTH_HS_N], rand[AUTH_HS_N];
    if ((*env)->GetArrayLength(env, seeds) != sizeof(s) || (*env)->GetArrayLength(env, r) != sizeof(rand)) {
        return NULL;
    }
    (*env)->GetByteArrayRegion(env, seeds, 0, sizeof(s), (jbyte*)s);
    (*env)->GetByteArrayRegion(env, r, 0, sizeof(rand), (jbyte*)rand);
    size_t len;
    unsigned char *m = bytes_of(env, message, &len), *out = malloc(AUTH_HS_PK_LEN + AUTH_HS_SIG_LEN);
    jbyteArray made = NULL;
    if (m && out) {
        auth_hs_key_t key;
        auth_hs_sig_t pieces;
        auth_hs_key_from_seeds(s, s + AUTH_HS_N, s + 2 * AUTH_HS_N, &key);
        auth_hs_public(&key, out);
        auth_hs_whole(out + AUTH_HS_PK_LEN, &pieces);
        auth_hs_sign_internal(&key, m, len, rand, &pieces);
        made = (*env)->NewByteArray(env, AUTH_HS_PK_LEN + AUTH_HS_SIG_LEN);
        if (made) {
            (*env)->SetByteArrayRegion(env, made, 0, AUTH_HS_PK_LEN + AUTH_HS_SIG_LEN, (const jbyte*)out);
        }
    }
    free(m);
    free(out);
    return made;
}

// The public key and the signature with exactly this random part, as a device makes it after both sides had their say in it
JNIEXPORT jbyteArray JNICALL Java_org_avilalabs_allodialkey_core_Main_deviceSign(JNIEnv* env, jclass c, jbyteArray secret, jbyteArray hash, jbyteArray r)
{
    unsigned char s[32], h[32], rand[AUTH_HS_N], digest[32];
    if ((*env)->GetArrayLength(env, secret) != sizeof(s) || (*env)->GetArrayLength(env, hash) != sizeof(h)
        || (*env)->GetArrayLength(env, r) != sizeof(rand)) {
        return NULL;
    }
    (*env)->GetByteArrayRegion(env, secret, 0, sizeof(s), (jbyte*)s);
    (*env)->GetByteArrayRegion(env, hash, 0, sizeof(h), (jbyte*)h);
    (*env)->GetByteArrayRegion(env, r, 0, sizeof(rand), (jbyte*)rand);
    unsigned char* out = malloc(AUTH_HS_PK_LEN + AUTH_HS_SIG_LEN);
    if (!out) {
        return NULL;
    }
    auth_hs_key_t key;
    auth_hs_sig_t pieces;
    auth_hs_key(s, &key);
    auth_hs_public(&key, out);
    auth_hs_whole(out + AUTH_HS_PK_LEN, &pieces);
    const bool right = auth_hs_sign_first(&key, out, h, sizeof(h), rand, &pieces, digest, NULL)
        && auth_hs_sign_again(&key, h, sizeof(h), rand, &pieces, digest, NULL);
    jbyteArray made = right ? (*env)->NewByteArray(env, AUTH_HS_PK_LEN + AUTH_HS_SIG_LEN) : NULL;
    if (made) {
        (*env)->SetByteArrayRegion(env, made, 0, AUTH_HS_PK_LEN + AUTH_HS_SIG_LEN, (const jbyte*)out);
    }
    free(out);
    return made;
}

// One wrong bit in that tree from now, while a signature is made (main/authority_hashsig.h)
JNIEXPORT void JNICALL Java_org_avilalabs_allodialkey_core_Main_hashFault(JNIEnv* env, jclass c, jint tree, jboolean beside)
{
    auth_hs_fault_in = (uint32_t)tree;
    auth_hs_fault_beside = beside;
}

JNIEXPORT jboolean JNICALL Java_org_avilalabs_allodialkey_core_Main_nistVerify(JNIEnv* env, jclass c, jbyteArray key, jbyteArray message, jbyteArray signature)
{
    unsigned char k[AUTH_HS_PK_LEN];
    if ((*env)->GetArrayLength(env, key) != sizeof(k)) {
        return JNI_FALSE;
    }
    (*env)->GetByteArrayRegion(env, key, 0, sizeof(k), (jbyte*)k);
    size_t len, sig_len;
    unsigned char *m = bytes_of(env, message, &len), *s = bytes_of(env, signature, &sig_len);
    const bool ok = m && s && auth_hs_verify_internal(k, m, len, s, sig_len);
    free(m);
    free(s);
    return ok ? JNI_TRUE : JNI_FALSE;
}
#endif

// The reader is kept from one picture to the next, as it learns how dark the codes are; without a picture it is put away
JAVA(jbyteArray, readCode)(JNIEnv* env, jclass c, jbyteArray gray, jint width, jint height)
{
    static k_quirc_t* q = NULL;
    if (!gray) {
        k_quirc_destroy(q);
        q = NULL;
        return NULL;
    }
    if (width < 21 || height < 21 || width > 1280 || height > 1280
        || (*env)->GetArrayLength(env, gray) < width * height || (!q && !(q = k_quirc_new()))
        || k_quirc_resize(q, width, height) != 0) {
        return NULL;
    }
    k_quirc_result_t* r = malloc(sizeof(*r));
    if (!r) {
        return NULL;
    }
    (*env)->GetByteArrayRegion(env, gray, 0, width * height, (jbyte*)k_quirc_begin(q, NULL, NULL));
    k_quirc_end(q, false);
    jbyteArray out = NULL;
    for (int i = 0, n = k_quirc_count(q); i < n && !out; ++i) {
        if (k_quirc_decode(q, i, r) == K_QUIRC_SUCCESS && r->data.payload_len > 0
            && (out = (*env)->NewByteArray(env, r->data.payload_len))) {
            (*env)->SetByteArrayRegion(env, out, 0, r->data.payload_len, (const jbyte*)r->data.payload);
        }
    }
    wipe(r, sizeof(*r));
    free(r);
    return out;
}

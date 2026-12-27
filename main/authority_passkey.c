// Passkeys: see authority_passkey.h.  P-256 is the mbedtls library's, which signs nothing else here.
#ifndef AMALGAMATED_BUILD
#include "authority_passkey.h"
#include "authority.h"
#include "jade_assert.h"
#include "keychain.h"
#include "random.h"
#include "sensitive.h"

#include <string.h>
#include <wally_core.h>
#include <wally_crypto.h>

#include <mbedtls/ecdsa.h>
#include <mbedtls/ecp.h>
#include <mbedtls/md.h>

// b || salt under a tag
static bool passkey_hash(const char* tag, const uint8_t secret[AUTH_PRIVKEY_LEN], const uint8_t* salt, uint8_t out[SHA256_LEN])
{
    uint8_t in[AUTH_PRIVKEY_LEN + AUTH_PASSKEY_SALT_LEN];
    SENSITIVE_PUSH(in, sizeof(in));
    memcpy(in, secret, AUTH_PRIVKEY_LEN);
    memcpy(in + AUTH_PRIVKEY_LEN, salt, AUTH_PASSKEY_SALT_LEN);
    const bool ok = wally_bip340_tagged_hash(in, sizeof(in), tag, out, SHA256_LEN) == WALLY_OK;
    SENSITIVE_POP(in);
    return ok;
}

// The site's secret of each number of seeds from 1 to 'n', one after the other
static bool passkey_secrets(
    const uint32_t wallet, const char* site, const size_t site_len, const bool old, const uint8_t n, uint8_t* secrets)
{
    uint8_t keys[KEYCHAIN_SLOTS_MAX * AUTH_PRIVKEY_LEN];
    SENSITIVE_PUSH(keys, sizeof(keys));
    bool ok = true;
    for (uint8_t slot = 1; ok && slot <= n; ++slot) {
        ok = authority_passkey_slot_key(slot, old && keychain_slot_has_old(slot), wallet, site, site_len,
            keys + (size_t)(slot - 1) * AUTH_PRIVKEY_LEN);
    }
    if (ok) {
        memcpy(secrets, keys, AUTH_PRIVKEY_LEN);
    }
    for (uint8_t seeds = 2; ok && seeds <= n; ++seeds) {
        ok = wally_bip340_tagged_hash(keys, (size_t)seeds * AUTH_PRIVKEY_LEN, AUTH_TAG_PASSKEY_MULTI,
                 secrets + (size_t)(seeds - 1) * AUTH_PRIVKEY_LEN, AUTH_PRIVKEY_LEN)
            == WALLY_OK;
    }
    SENSITIVE_POP(keys);
    return ok;
}

static bool passkey_id_is(const uint8_t secret[AUTH_PRIVKEY_LEN], const uint8_t id[AUTH_PASSKEY_ID_LEN], bool* ok)
{
    uint8_t tag[SHA256_LEN];
    *ok = passkey_hash(AUTH_TAG_PASSKEY_ID, secret, id, tag);
    uint8_t diff = 0;
    for (size_t i = 0; i < AUTH_PASSKEY_ID_LEN - AUTH_PASSKEY_SALT_LEN; ++i) {
        diff |= tag[i] ^ id[AUTH_PASSKEY_SALT_LEN + i];
    }
    return *ok && diff == 0;
}

// The key pair of an id.  'key' is initialised by the caller, who frees it
static bool passkey_pair(const uint8_t secret[AUTH_PRIVKEY_LEN], const uint8_t* salt, mbedtls_ecp_keypair* key)
{
    uint8_t d[SHA256_LEN];
    SENSITIVE_PUSH(d, sizeof(d));
    // Reading the key refuses 0 and anything from the order up, which a hash gives once in 2^32
    const bool ok = passkey_hash(AUTH_TAG_PASSKEY_KEY, secret, salt, d)
        && mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1, key, d, sizeof(d)) == 0
        && mbedtls_ecp_check_privkey(&key->MBEDTLS_PRIVATE(grp), &key->MBEDTLS_PRIVATE(d)) == 0
        && mbedtls_ecp_mul(&key->MBEDTLS_PRIVATE(grp), &key->MBEDTLS_PRIVATE(Q), &key->MBEDTLS_PRIVATE(d),
               &key->MBEDTLS_PRIVATE(grp).G, random_mbedtls_cb, NULL)
            == 0;
    SENSITIVE_POP(d);
    return ok;
}

bool authority_passkey_new(const uint32_t wallet, const char* site, const size_t site_len,
    uint8_t id[AUTH_PASSKEY_ID_LEN], uint8_t pubkey[AUTH_PASSKEY_PUBKEY_LEN])
{
    JADE_ASSERT(site);
    JADE_ASSERT(id);
    JADE_ASSERT(pubkey);
    const uint8_t n = keychain_slot_count();
    uint8_t secrets[KEYCHAIN_SLOTS_MAX * AUTH_PRIVKEY_LEN];
    SENSITIVE_PUSH(secrets, sizeof(secrets));
    const uint8_t* const secret = secrets + (size_t)(n - 1) * AUTH_PRIVKEY_LEN;
    bool made = false;
    bool ok = passkey_secrets(wallet, site, site_len, false, n, secrets);
    // Another salt for the one in 2^32 that gives no key.  More than a few in a row is a fault
    for (int i = 0; ok && !made && i < 4; ++i) {
        uint8_t tag[SHA256_LEN];
        get_random(id, AUTH_PASSKEY_SALT_LEN);
        ok = passkey_hash(AUTH_TAG_PASSKEY_ID, secret, id, tag);
        memcpy(id + AUTH_PASSKEY_SALT_LEN, tag, AUTH_PASSKEY_ID_LEN - AUTH_PASSKEY_SALT_LEN);
        mbedtls_ecp_keypair key;
        mbedtls_ecp_keypair_init(&key);
        uint8_t point[1 + AUTH_PASSKEY_PUBKEY_LEN];
        size_t len = 0;
        made = ok && passkey_pair(secret, id, &key)
            && mbedtls_ecp_point_write_binary(&key.MBEDTLS_PRIVATE(grp), &key.MBEDTLS_PRIVATE(Q),
                   MBEDTLS_ECP_PF_UNCOMPRESSED, &len, point, sizeof(point))
                == 0
            && len == sizeof(point);
        if (made) {
            memcpy(pubkey, point + 1, AUTH_PASSKEY_PUBKEY_LEN);
        }
        mbedtls_ecp_keypair_free(&key); // and erases it
    }
    SENSITIVE_POP(secrets);
    return made;
}

size_t authority_passkey_find(const uint32_t wallet, const char* site, const size_t site_len,
    const uint8_t ids[][AUTH_PASSKEY_ID_LEN], const size_t n, auth_passkey_origin_t* origin, bool* ok)
{
    JADE_ASSERT(site);
    JADE_ASSERT(ids);
    JADE_ASSERT(origin);
    JADE_ASSERT(ok);
    const uint8_t slots = keychain_slot_count();
    bool any_old = false;
    for (uint8_t slot = 1; slot <= slots; ++slot) {
        any_old |= keychain_slot_has_old(slot);
    }
    size_t found = n;
    *ok = true;
    uint8_t secrets[KEYCHAIN_SLOTS_MAX * AUTH_PRIVKEY_LEN];
    SENSITIVE_PUSH(secrets, sizeof(secrets));
    for (int old = 0; *ok && found == n && old <= (any_old ? 1 : 0); ++old) {
        *ok = passkey_secrets(wallet, site, site_len, old, slots, secrets);
        for (uint8_t seeds = slots; *ok && found == n && seeds >= 1; --seeds) {
            for (size_t i = 0; *ok && found == n && i < n; ++i) {
                if (passkey_id_is(secrets + (size_t)(seeds - 1) * AUTH_PRIVKEY_LEN, ids[i], ok)) {
                    found = i;
                    origin->seeds = seeds;
                    origin->old = old;
                }
            }
        }
    }
    SENSITIVE_POP(secrets);
    return *ok ? found : n;
}

bool authority_passkey_sign(const uint32_t wallet, const char* site, const size_t site_len,
    const auth_passkey_origin_t* origin, const uint8_t id[AUTH_PASSKEY_ID_LEN], const uint8_t client_hash[32],
    uint8_t data[AUTH_PASSKEY_DATA_LEN], uint8_t sig[AUTH_PASSKEY_SIG_MAX], size_t* sig_len)
{
    JADE_ASSERT(site);
    JADE_ASSERT(origin && origin->seeds >= 1 && origin->seeds <= keychain_slot_count());
    JADE_ASSERT(id);
    JADE_ASSERT(client_hash);
    JADE_ASSERT(data);
    JADE_ASSERT(sig);
    JADE_ASSERT(sig_len);

    // What is signed names the site: written here, so that a passkey signs for its own site only
    uint8_t signed_data[AUTH_PASSKEY_DATA_LEN + SHA256_LEN];
    uint8_t hash[SHA256_LEN];
    bool ok = wally_sha256((const unsigned char*)site, site_len, data, SHA256_LEN) == WALLY_OK;
    data[SHA256_LEN] = AUTH_PASSKEY_FLAGS;
    memset(data + SHA256_LEN + 1, 0, 4);
    memcpy(signed_data, data, AUTH_PASSKEY_DATA_LEN);
    memcpy(signed_data + AUTH_PASSKEY_DATA_LEN, client_hash, SHA256_LEN);
    ok = ok && wally_sha256(signed_data, sizeof(signed_data), hash, sizeof(hash)) == WALLY_OK;

    uint8_t secrets[KEYCHAIN_SLOTS_MAX * AUTH_PRIVKEY_LEN];
    SENSITIVE_PUSH(secrets, sizeof(secrets));
    const uint8_t* const secret = secrets + (size_t)(origin->seeds - 1) * AUTH_PRIVKEY_LEN;
    mbedtls_ecdsa_context key;
    mbedtls_ecdsa_init(&key);
    // The nonce comes from the key and the hash (RFC 6979).  Checked before it goes out: a signature with an error in
    // it can give away the key
    bool hashed = false;
    ok = ok && passkey_secrets(wallet, site, site_len, origin->old, origin->seeds, secrets)
        && passkey_id_is(secret, id, &hashed) && hashed && passkey_pair(secret, id, &key)
        && mbedtls_ecdsa_write_signature(
               &key, MBEDTLS_MD_SHA256, hash, sizeof(hash), sig, AUTH_PASSKEY_SIG_MAX, sig_len, random_mbedtls_cb, NULL)
            == 0
        && mbedtls_ecdsa_read_signature(&key, hash, sizeof(hash), sig, *sig_len) == 0;
    mbedtls_ecdsa_free(&key); // and erases it
    SENSITIVE_POP(secrets);
    if (!ok) {
        memset(sig, 0, AUTH_PASSKEY_SIG_MAX);
        *sig_len = 0;
    }
    return ok;
}
#endif // AMALGAMATED_BUILD

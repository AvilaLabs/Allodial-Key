#ifndef AUTHORITY_PASSKEY_H_
#define AUTHORITY_PASSKEY_H_

// Passkeys (WebAuthn), for sites that take one and do not know this key (docs/PASSKEYS.md).  They want signatures
// on NIST's P-256, so these keys have a branch of their own that nothing else rests on.
//
//   m/P'/w'/4'/s0'/s1'/s2'/s3'      the site's passkey secret, one per seed.  With one seed it is b, with more
//                                   b = TH("authority/v0/passkey/multi", k_1 || ... || k_n)
//   si = be32(h[4i..4i+3]) & 0x7fffffff, h = TH("authority/v0/passkey/site", site)
//
//   id  = salt || TH("authority/v0/passkey/id", b || salt)[0..15]      salt: 16 random bytes, one per passkey
//   key = TH("authority/v0/passkey/key", b || salt), a P-256 private key
//
// Nothing is stored: a site gives back the id, and the seed gives the key again.  An id says nothing about
// the seeds, about other passkeys, or that this device made it.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AUTH_PASSKEY_SALT_LEN 16
#define AUTH_PASSKEY_ID_LEN 32
#define AUTH_PASSKEY_PUBKEY_LEN 64 // x || y
#define AUTH_PASSKEY_DATA_LEN 37 // SHA256(site) || flags || counter
#define AUTH_PASSKEY_SIG_MAX 72 // DER
#define AUTH_PASSKEY_IDS_MAX 32

// The user was there and unlocked the device with the PIN; the key can be backed up, and is, by the seed words.
// The counter stays 0, which the standard allows: a device that stores nothing cannot count.
#define AUTH_PASSKEY_FLAGS 0x1du

// Which secret an id was made with
typedef struct {
    uint8_t seeds; // the first so many
    bool old; // with the old seed of each slot that has one
} auth_passkey_origin_t;

// A new passkey for (wallet, site), made from all the seeds there are now
bool authority_passkey_new(uint32_t wallet, const char* site, size_t site_len, uint8_t id[AUTH_PASSKEY_ID_LEN],
    uint8_t pubkey[AUTH_PASSKEY_PUBKEY_LEN]);

// Which of 'n' ids was made here for (wallet, site): its index, or n if there is none.  One made from what a new
// passkey would be made from comes before the others.  'ok' false: failed
size_t authority_passkey_find(uint32_t wallet, const char* site, size_t site_len, const uint8_t ids[][AUTH_PASSKEY_ID_LEN],
    size_t n, auth_passkey_origin_t* origin, bool* ok);

// The signature that signs in with a passkey, on the data written here and the hash of what the browser says
bool authority_passkey_sign(uint32_t wallet, const char* site, size_t site_len, const auth_passkey_origin_t* origin,
    const uint8_t id[AUTH_PASSKEY_ID_LEN], const uint8_t client_hash[32], uint8_t data[AUTH_PASSKEY_DATA_LEN],
    uint8_t sig[AUTH_PASSKEY_SIG_MAX], size_t* sig_len);

#endif /* AUTHORITY_PASSKEY_H_ */

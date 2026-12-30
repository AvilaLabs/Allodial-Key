#ifndef AUTHORITY_H_
#define AUTHORITY_H_

// The key tree (docs/DESIGN.md): plain BIP32 from the seed's master key,
// under purpose P = 75698983, and anti-exfil signing with owner keys.
//
//   m/P'/w'/0'                    owner branch of wallet w: its xpub is the watch-only key
//   m/P'/w'/0'/c0/c1/c2/c3        owner key for context c (non-hardened)
//   m/P'/w'/1'/g'                 everyday branch, generation g (given to a computer)
//   m/P'/w'/1'/g'/c0'/c1'/c2'/c3' everyday key for context c
//   m/P'/w'/2'/c0'/c1'/c2'/c3'    hash-based owner key for context c
//   m/P'/w'/3'/s0'/s1'/s2'/s3'/n' password n for site s, never given to a computer but one at a time
//   m/P'/w'/1'/g'/s0'/../s3'/n'   the same from the everyday branch, made by the computer (docs/PASSWORDS.md)
//   m/P'/w'/4'/s0'/s1'/s2'/s3'    what the passkeys of site s are made from, never given away (authority_passkey.h)
//   m/P'/w'/5'/d0'/d1'/d2'/d3'    this device's key for the public account d, a DID (docs/PUBLIC.md)
//   m/P'/w'/6'/h0'/h1'/h2'/h3'    what the key of one locked file is made from, given one at a time (docs/LOCKS.md)
//   m/P'/w'/7'                    hash-based owner key for all your contacts in wallet w (docs/PROTOCOL.md section 15)
//
//   ci = be32(h[4i..4i+3]) & 0x7fffffff, h = tagged_hash("authority/v0/context", context)
//
// No private key on or under the owner branch ever leaves the device: with
// the watch-only key it would give away the whole branch (BIP32).

#include "authority_hashsig.h"
#include "authority_message.h"
#include "authority_plc.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AUTH_PURPOSE 75698983u
#define AUTH_BRANCH_OWNER 0u
#define AUTH_BRANCH_EVERYDAY 1u
#define AUTH_BRANCH_HASH 2u // owner hash keys: m/P'/w'/2'/c0'/c1'/c2'/c3'
#define AUTH_BRANCH_PASSWORD 3u
#define AUTH_BRANCH_PASSKEY 4u
#define AUTH_BRANCH_PLC 5u
#define AUTH_BRANCH_LOCK 6u
#define AUTH_BRANCH_HASH_ALL 7u

// Domain-separation strings.  Changing any of these changes every key and
// signature: they carry a version so a later format can live beside this one.
#define AUTH_TAG_CONTEXT "authority/v0/context"
#define AUTH_TAG_MESSAGE "authority/v0/message"
#define AUTH_TAG_REPLACE "authority/v0/replace"
#define AUTH_TAG_KEYSET "authority/v0/keyset"
#define AUTH_TAG_OWNER_LIST "authority/v0/owner-list"
#define AUTH_TAG_OWNER_BLIND "authority/v0/owner-hash-blind"
#define AUTH_TAG_OWNER_HASH "authority/v0/owner-hash"
#define AUTH_TAG_ROWS "authority/v0/rows"
#define AUTH_TAG_ROWS_LEAF "authority/v0/rows-leaf"
#define AUTH_TAG_ROWS_NODE "authority/v0/rows-node"
#define AUTH_TAG_EVERYDAY_MULTI "authority/v0/everyday-multi"
#define AUTH_TAG_EVERYDAY_HASH "authority/v0/everyday-hash"
#define AUTH_TAG_PASSWORD_SITE "authority/v0/password/site"
#define AUTH_TAG_PASSWORD_MULTI "authority/v0/password/multi"
#define AUTH_TAG_PASSKEY_SITE "authority/v0/passkey/site"
#define AUTH_TAG_PASSKEY_MULTI "authority/v0/passkey/multi"
#define AUTH_TAG_PLC_DID "authority/v0/plc/did"
#define AUTH_TAG_PLC_MULTI "authority/v0/plc/multi"
#define AUTH_TAG_LOCK_FILE "authority/v0/lock/file"
#define AUTH_TAG_LOCK_MULTI "authority/v0/lock/multi"
#define AUTH_TAG_LOCK_KEY "authority/v0/lock/key"
#define AUTH_TAG_PASSKEY_ID "authority/v0/passkey/id"
#define AUTH_TAG_PASSKEY_KEY "authority/v0/passkey/key"
// Anti-exfil tags: BIP340 part of the Avila Labs anti-exfil standard (0.21.0)
#define AUTH_TAG_S2C_DATA "s2c/schnorr/data"
#define AUTH_TAG_S2C_POINT "s2c/schnorr/point"
#define AUTH_TAG_S2C_NONCE "s2c/schnorr/nonce"

#define AUTH_OWNER_PATH_LEN 7
#define AUTH_EVERYDAY_PATH_LEN 8
#define AUTH_HASH_PATH_LEN 7
#define AUTH_PASSWORD_PATH_LEN 8
#define AUTH_PASSKEY_PATH_LEN 7
#define AUTH_PLC_PATH_LEN 7
#define AUTH_LOCK_PATH_LEN 7
#define AUTH_LOCK_ID_LEN 16
#define AUTH_PASSWORD_NUMBER_MAX 1023u
#define AUTH_PUBKEY_LEN 32
#define AUTH_EVERYDAY_LEN 64 // of a public everyday key: the curve key, then the hash-based one
#define AUTH_SIG_LEN 64
#define AUTH_HASH_LEN 32
#define AUTH_COMMITMENT_LEN 32
#define AUTH_ENTROPY_LEN 32
#define AUTH_SIGNER_COMMITMENT_LEN 33
#define AUTH_CHAIN_CODE_LEN 32
#define AUTH_EC_PUBKEY_LEN 33
#define AUTH_PRIVKEY_LEN 32

// The four context words
void authority_context_words(const char* context, size_t context_len, uint32_t words[4]);

// tagged_hash("authority/v0/message", len(context) || context || message)
void authority_message_hash(
    const char* context, size_t context_len, const char* message, size_t message_len, uint8_t hash[AUTH_HASH_LEN]);

// tagged_hash("authority/v0/replace", len(context) || context || be32(generation) || both halves of the everyday key)
void authority_replace_hash(const char* context, size_t context_len, uint32_t generation,
    const uint8_t everyday[AUTH_EVERYDAY_LEN], uint8_t hash[AUTH_HASH_LEN]);

// Keys (all need an unlocked keychain).  The device holds a key set of n seeds, in slots 1 to n (keychain.h):
// owner keys, the watch-only key and the everyday branches are per slot (1 to n); the everyday key for a
// context is one key from all the seeds: with one seed its own key, with more
// TH("authority/v0/everyday-multi", k_1 || ... || k_n) mod the curve order.  Its other half is the hash-based key made from
// TH("authority/v0/everyday-hash", k_1 || c_1 || ... || k_n || c_n), c_i the chain codes that come with the k_i: who
// breaks the curve has the private key, but not the chain codes.  Owner keys (and only they) can
// come from the slot's old seed instead of its current one: 'old' says which, always given explicitly.
bool authority_owner_pubkey(uint8_t slot, bool old, uint32_t wallet, const char* context, size_t context_len, uint8_t pubkey[AUTH_PUBKEY_LEN]);
bool authority_everyday_key(
    uint32_t wallet, uint32_t generation, const char* context, size_t context_len, uint8_t everyday[AUTH_EVERYDAY_LEN]);
bool authority_watchonly(uint8_t slot,
    uint32_t wallet, uint8_t chain_code[AUTH_CHAIN_CODE_LEN], uint8_t pubkey[AUTH_EC_PUBKEY_LEN]);
bool authority_everyday_branch(uint8_t slot,
    uint32_t wallet, uint32_t generation, uint8_t chain_code[AUTH_CHAIN_CODE_LEN], uint8_t privkey[AUTH_PRIVKEY_LEN]);

// Anti-exfil step 1, with the owner key for (wallet, context): commit to the
// nonce, given the host's commitment H(entropy)
bool authority_signer_commit(uint8_t slot, bool old, uint32_t wallet, const char* context, size_t context_len,
    const uint8_t hash[AUTH_HASH_LEN], const uint8_t host_commitment[AUTH_COMMITMENT_LEN],
    uint8_t signer_commitment[AUTH_SIGNER_COMMITMENT_LEN]);

// Anti-exfil step 2: sign, given the host entropy (checked against the commitment)
bool authority_sign(uint8_t slot, bool old, uint32_t wallet, const char* context, size_t context_len, const uint8_t hash[AUTH_HASH_LEN],
    const uint8_t host_commitment[AUTH_COMMITMENT_LEN], const uint8_t host_entropy[AUTH_ENTROPY_LEN],
    uint8_t sig[AUTH_SIG_LEN]);

// The secret that the password for (wallet, site, number) is written from (docs/PASSWORDS.md): with one seed
// its key at the path above, with more TH("authority/v0/password/multi", k_1 || ... || k_n).  A site is named
// like a context, but by another tag, so no password shares a key with a sign-in.  'old': each slot that has an
// old seed uses that one, for the password a site had before a seed was replaced.  'seeds': made of the first ones only,
// for one from before others were added (else all there are).
// Caller must SENSITIVE_PUSH the key.
bool authority_password_key(uint8_t seeds, bool old, uint32_t wallet, const char* site, size_t site_len, uint32_t number,
    uint8_t key[AUTH_PRIVKEY_LEN]);

// The key of one file that a program has locked (docs/LOCKS.md), named by the program, the file's id and the label that
// the person sees.  It is TH("authority/v0/lock/key", k) with k the key at the path above, or with more than one seed
// TH("authority/v0/lock/multi", k_1 || ... || k_n).  'seeds' and 'old' as for a password.
// Caller must SENSITIVE_PUSH the key.
bool authority_lock_key(uint8_t seeds, bool old, uint32_t wallet, const char* name, size_t name_len,
    const uint8_t id[AUTH_LOCK_ID_LEN], const char* label, size_t label_len, uint8_t key[AUTH_PRIVKEY_LEN]);

// One seed's part of what a site's passkeys are made from (authority_passkey.h).  Caller must SENSITIVE_PUSH the key.
bool authority_passkey_slot_key(uint8_t slot, bool old, uint32_t wallet, const char* site, size_t site_len, uint8_t key[AUTH_PRIVKEY_LEN]);

// This device's key for a public account (docs/PUBLIC.md), named by its DID: with one seed the key at the path above,
// with more TH("authority/v0/plc/multi", k_1 || ... || k_n).  'seeds' as for a password, and 'old' has a bit for each
// slot whose replaced seed takes the place of the one it has now, the lowest for slot 1.  The directory takes ECDSA signatures only.  The public key is written as it is in the record, "did:key:z..."
typedef struct {
    uint8_t seeds;
    uint16_t old;
} auth_plc_origin_t;
bool authority_plc_pubkey(const auth_plc_origin_t* origin, uint32_t wallet, const char* did, size_t did_len,
    uint8_t pubkey[AUTH_EC_PUBKEY_LEN], char text[AUTH_PLC_KEY_MAX + 1]);
// Which of this device's keys are in the record: how many, where each one is there, the newest first, and what that one is
// from.  It looks for those from before all the seeds were replaced that have been, before each one was, between two that
// were replaced one after the other, and from before seeds were added.  0 if none is
uint8_t authority_plc_find(const auth_plc_op_t* op, uint32_t wallet, const char* did, size_t did_len,
    auth_plc_origin_t* origin, uint8_t at[AUTH_PLC_KEYS_MAX]);
// Anti-exfil as above, by the ECDSA part of the same standard: first the commitment to the nonce, then the
// signature, r || s with the low s
bool authority_plc_commit(const auth_plc_origin_t* origin, uint32_t wallet, const char* did, size_t did_len,
    const uint8_t hash[AUTH_HASH_LEN], const uint8_t host_commitment[AUTH_COMMITMENT_LEN],
    uint8_t signer_commitment[AUTH_SIGNER_COMMITMENT_LEN]);
bool authority_plc_sign(const auth_plc_origin_t* origin, uint32_t wallet, const char* did, size_t did_len,
    const uint8_t hash[AUTH_HASH_LEN], const uint8_t host_commitment[AUTH_COMMITMENT_LEN],
    const uint8_t host_entropy[AUTH_ENTROPY_LEN], uint8_t sig[AUTH_SIG_LEN]);

// The owner's hash-based key for (wallet, context): the quantum path.
// Caller must SENSITIVE_PUSH the key.
bool authority_owner_hashkey(uint8_t slot, bool old, uint32_t wallet, const char* context, size_t context_len, auth_hs_key_t* key);

// The one hash-based owner key of a wallet with contacts, and what the names there begin with: "chat/", "pay/" or "file/".
// NULL for every other wallet.  Caller must SENSITIVE_PUSH the key.
const char* authority_contact_names(uint32_t wallet);
bool authority_contact_hashkey(uint8_t slot, bool old, uint32_t wallet, auth_hs_key_t* key);
// What hides that key's public half from a contact until it has signed something, by the name that they have
void authority_owner_hash(const uint8_t chain_code[AUTH_CHAIN_CODE_LEN], const char* context, size_t context_len,
    const uint8_t hash_owner[AUTH_HS_PK_LEN], uint8_t out[AUTH_HASH_LEN]);
// The tree with what every contact in a wallet is told, whose top that key signs
void authority_rows_leaf(const uint8_t change[AUTH_HASH_LEN], uint8_t out[AUTH_HASH_LEN]);
void authority_rows_node(const uint8_t a[AUTH_HASH_LEN], const uint8_t b[AUTH_HASH_LEN], uint8_t out[AUTH_HASH_LEN]);
void authority_rows_signed(uint32_t wallet, const uint8_t top[AUTH_HASH_LEN], uint8_t out[AUTH_HASH_LEN]);

// The slot's owner key pair for (wallet, context): the curve key and the public hash-based key
bool authority_owner_slot_keys(uint8_t slot, bool old, uint32_t wallet, const char* context, size_t context_len,
    uint8_t pubkey[AUTH_PUBKEY_LEN], uint8_t hash_pubkey[AUTH_HS_PK_LEN]);

// The key set of an account (docs/PROTOCOL.md): TH("authority/v0/keyset", m || n || curve_1 || hash_1 || ...)
void authority_key_set_hash(uint8_t threshold, uint8_t n, const uint8_t pubkeys[][AUTH_PUBKEY_LEN],
    const uint8_t hash_pubkeys[][AUTH_HS_PK_LEN], uint8_t out[AUTH_HASH_LEN]);

#endif /* AUTHORITY_H_ */

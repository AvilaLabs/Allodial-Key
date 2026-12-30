#ifndef AMALGAMATED_BUILD
#include "../authority.h"
#include "../authority_pages.h"
#include "../authority_passkey.h"
#include "../authority_plc.h"
#include "../jade_assert.h"
#include "../jade_wally_verify.h"
#include "../keychain.h"
#include "../process.h"
#include "../sensitive.h"
#include "../ui.h"
#include "../utils/cbor_rpc.h"
#include "../utils/malloc_ext.h"

#include "process_utils.h"

#include <string.h>
#include <wally_core.h>

bool show_authority_request_activity(const auth_request_t* req);

// Requests (docs/DESIGN.md, section "What the device does"):
//
//   authority_get_keyset     {}                            -> {slots, threshold, device_only: [slots], old: [slots],
//                                                             marks: [8 bytes per slot], old_marks: [per old slot],
//                                                             origins: a byte per slot, old_origins: per old slot, checked: [slot, ...]}
//   authority_get_pubkey     {wallet?, context, slot?, old?} -> {pubkey, hash_pubkey} of the seed in the slot
//                                                             (old: of the slot's old seed)
//   authority_get_watchonly  {wallet?, slot?}              -> {chain_code, pubkey}  (owner branch xpub), and for a wallet with
//                                                             contacts {.., hash_owner} (docs/PROTOCOL.md section 15)
//   authority_get_everyday   {wallet?, generation}         -> {chain_code, privkey} (everyday branch), or with
//                                                             more than one seed {branches: [[chain_code, privkey], ...]}
//                                                             one per seed in slot order
//   authority_get_password   {wallet?, site, number, old?, seeds?} -> {key}: what the password is written from
//                                                             (seeds: the first ones only, before others were added)
//                                                             (docs/PASSWORDS.md; old: as before a seed was replaced)
//   authority_get_lock       {wallet?, name, id, label, old?, seeds?} -> {key}: the key of one locked file (docs/LOCKS.md)
//   authority_new_passkey    {wallet?, site, exclude?: [ids]} -> {id, pubkey}, or {id} if one of those was made here
//   authority_use_passkey    {wallet?, site, client_hash, ids} -> {id, data, signature}, by the first that was made here
//                                                             (docs/PASSKEYS.md)
//   authority_get_plc_key    {wallet?, did, from?}         -> {pubkey, earlier?}: this device's key for a public account,
//                            and which others in the record 'from' are its own, from seeds it had before
//                                                             (docs/PUBLIC.md)
//   authority_sign_plc       {wallet?, did, from, to, ae_host_commitment} -> {signer_commitment, pubkey, id}, then
//   authority_signature      {ae_host_entropy}             -> {signature}: r || s of ECDSA over id, the SHA-256 of 'to'.
//                                                             'from' is the operation before it, with its signature
//   authority_sign           {wallet?, context, message, signers?, ae_host_commitment}
//                                                          -> {signer_commitment, pubkey, id}
//   authority_replace        {wallet?, context, generation, signers?, ae_host_commitment}
//                                                          -> {signer_commitment, pubkey, id, everyday_pubkey, everyday_hash}
//   authority_signup         {wallet?, context, generation, challenge, signers?, ae_host_commitment}
//                                                          -> {signer_commitment, pubkey, id, everyday_pubkey,
//                                                              everyday_hash, hash_pubkey, ...}
//   authority_contact        {wallet?, context, address, sequence, signers?, ae_host_commitment}
//                                                          -> {signer_commitment, pubkey, id, ...}
//   authority_ways           {wallet?, context, none, sequence, signers?, ae_host_commitment}
//                                                          -> {signer_commitment, pubkey, id, ...}
//   authority_swap           {wallet?, context, slot, sequence, signers?, ae_host_commitment}
//                                                          -> {signer_commitment, pubkey, id, slot_keys, ...}
//   authority_move           {wallet?, context, old_key_set, generation, sequence, slots, old_slots, ae_host_commitments}
//                                                          -> {signing, keys, threshold, key_set, id, everyday_pubkey,
//                                                              everyday_hash}
//   then, after any of the last seven:
//   authority_signature      {ae_host_entropy}             -> {signature, hash_signature_parts}: the 64-byte BIP340
//                                                             signature over id, and in how many parts the other one comes
//                                                             (over QR also {hash_signature}, the whole of it)
//   authority_hash_signature {part}                        -> the bytes of that part, asked for in order from 0
//
// A key set of n seeds with threshold m (keychain.h): 'signers' lists exactly m distinct slots (1 to n), the
// first m if left out, and each signs the same id, both halves.  'old' (every signing request but the sign-up)
// lists signers, distinct, each of which has an old seed: those sign with it in place of the current one.
// Nothing else comes from an old seed: the keys a swap or a sign-up names are the current seeds'.  With one signer (the only case for one
// seed) the exchange is exactly the one above.  With 'ae_host_commitments' (a list, one per signer, in the
// order of 'signers') in place of 'ae_host_commitment' the exchange is the listed one: the reply carries
// 'signing' [[signer_commitment, hash_rdev], ...] and 'keys' [[pubkey, hash_pubkey], ...] (the signers', in
// order; for authority_signup all n slots in slot order, with 'threshold' and 'key_set'), the host sends
// 'ae_host_entropies' (a list), the answer is {signatures: [...], hash_signature_parts} and the hash
// signatures are fetched one signer after the other, {signer, part}, the parts in order.
//
// authority_move takes the listed exchange only.  'slots' are exactly m distinct slots, whose signatures are the new
// keys'; 'old_slots' are up to n distinct slots, whose signatures are the keys' the account has now (none if those are
// not on this device).  'old_key_set' names all of those: signed for an account of that key set, it moves no other, not
// even the same account once it has other keys.  Both sign the same id with the same keys, so a slot in both signs once: the signers are
// 'slots', then those of 'old_slots' that are not among them, and commitments, signatures and parts go by that order.
//
// The sign-up, contact, swap and move requests compose their statements (docs/PROTOCOL.md) from keys and
// values the device derives itself; authority_sign refuses a message that begins like any of them.
//
// Every request is shown in full and needs the user's accept on the last page.  Only the source that
// sent a request may continue its exchange: a message from another source is refused and the exchange
// goes on.

// Optional wallet (default 0) and, if wanted, a required generation
static bool get_indexes(jade_process_t* process, const CborValue* params, uint32_t* wallet, uint32_t* generation)
{
    *wallet = 0;
    if (rpc_has_field_data("wallet", params) && (!rpc_get_uint32("wallet", params, wallet) || *wallet > AUTH_INDEX_MAX)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid wallet");
        return false;
    }
    if (generation
        && (!rpc_get_uint32("generation", params, generation) || *generation > AUTH_GENERATION_MAX)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid generation");
        return false;
    }
    return true;
}

// Copies a text field of at most 'max' bytes into 'out' (max + 1 bytes).
// Jade's own string getters treat an embedded NUL as a fatal assertion
// (the device restarts); here it is simply invalid input.
static bool get_text(const CborValue* params, const char* field, char* out, const size_t max, size_t* len)
{
    CborValue v;
    size_t n = 0;
    size_t written = max + 1;
    *len = 0;
    if (cbor_value_map_find_value(params, field, &v) != CborNoError || !cbor_value_is_text_string(&v)
        || cbor_value_calculate_string_length(&v, &n) != CborNoError || n > max
        || cbor_value_copy_text_string(&v, out, &written, NULL) != CborNoError || written != n
        || memchr(out, '\0', n)) {
        return false;
    }
    *len = n;
    return true;
}

// Copies a valid context into 'out' (the message buffer is reused by the GUI's wait loop)
static bool get_context(jade_process_t* process, const CborValue* params, char out[AUTH_CONTEXT_MAX_LEN + 1], size_t* len)
{
    if (!get_text(params, "context", out, AUTH_CONTEXT_MAX_LEN, len) || !auth_context_valid(out, *len)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid context");
        return false;
    }
    return true;
}

// A counter field (contact sequence) of at most AUTH_SEQUENCE_MAX
static bool get_counter(jade_process_t* process, const CborValue* params, const char* field, uint32_t* value)
{
    if (!rpc_get_uint32(field, params, value) || *value > AUTH_SEQUENCE_MAX) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid counter");
        return false;
    }
    return true;
}

// The signers of a request and the host's commitments (see the header comment)
typedef struct {
    uint8_t n; // the key set: seeds
    uint8_t m; // threshold
    uint8_t count; // signers, == m (a move: up to n)
    uint8_t slots[AUTH_SLOTS_MAX];
    bool multi; // the list shape of the exchange
    bool old[AUTH_SLOTS_MAX]; // signer i signs with its old seed
    uint8_t host_commitment[AUTH_SLOTS_MAX][AUTH_COMMITMENT_LEN];
} signing_t;

static void request_signers(auth_request_t* req, const signing_t* sg)
{
    req->slots = sg->n;
    req->threshold = sg->m;
    req->signer_count = sg->count;
    memcpy(req->signers, sg->slots, sg->count);
    req->old = 0;
    for (uint8_t i = 0; i < sg->count; ++i) {
        req->old |= sg->old[i] ? (uint16_t)(1u << (sg->slots[i] - 1)) : 0;
    }
}

// A slot of 1 to n, 1 if left out
static bool get_slot(jade_process_t* process, const CborValue* params, uint8_t* slot)
{
    uint32_t v = 1;
    if (rpc_has_field_data("slot", params)
        && (!rpc_get_uint32("slot", params, &v) || v < 1 || v > keychain_slot_count())) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid slot");
        return false;
    }
    *slot = (uint8_t)v;
    return true;
}

// A list of at most 'max' slots, each of 1 to n and named once
static bool get_slots(const CborValue* params, const char* field, const size_t max, uint8_t* slots, uint8_t* count)
{
    CborValue arr, item;
    size_t len = 0;
    *count = 0;
    if (!rpc_get_array(field, params, &arr, &len) || len > max
        || cbor_value_enter_container(&arr, &item) != CborNoError) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        uint64_t v = 0;
        if (!cbor_value_is_unsigned_integer(&item) || cbor_value_get_uint64(&item, &v) != CborNoError || v < 1
            || v > keychain_slot_count() || cbor_value_advance(&item) != CborNoError || memchr(slots, (int)v, i)) {
            return false;
        }
        slots[i] = (uint8_t)v;
    }
    *count = (uint8_t)len;
    return true;
}

// 'ae_host_commitments', one per signer
static bool get_commitments(jade_process_t* process, const CborValue* params, signing_t* sg)
{
    CborValue arr, item;
    size_t len = 0;
    bool ok = !rpc_has_field_data("ae_host_commitment", params)
        && rpc_get_array("ae_host_commitments", params, &arr, &len) && len == sg->count
        && cbor_value_enter_container(&arr, &item) == CborNoError;
    for (size_t i = 0; ok && i < len; ++i) {
        size_t n = AUTH_COMMITMENT_LEN;
        ok = cbor_value_is_byte_string(&item) && cbor_value_get_string_length(&item, &n) == CborNoError
            && n == AUTH_COMMITMENT_LEN
            && cbor_value_copy_byte_string(&item, sg->host_commitment[i], &n, &item) == CborNoError
            && n == AUTH_COMMITMENT_LEN;
    }
    if (!ok) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_commitments");
        return false;
    }
    sg->multi = true;
    return true;
}

// 'signers' (exactly m distinct slots the device holds, the first m if left out) and the commitments
static bool get_signing(jade_process_t* process, const CborValue* params, signing_t* sg)
{
    memset(sg, 0, sizeof(*sg));
    sg->n = keychain_slot_count();
    sg->m = keychain_threshold();
    sg->count = sg->m;
    if (rpc_has_field_data("signers", params)) {
        uint8_t count;
        if (!get_slots(params, "signers", sg->m, sg->slots, &count) || count != sg->m) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid signers");
            return false;
        }
    } else {
        for (uint8_t i = 0; i < sg->m; ++i) {
            sg->slots[i] = i + 1;
        }
    }
    if (rpc_has_field_data("old", params)) {
        // signers (a subset of them, once each) that sign with their old seed
        CborValue arr, item;
        size_t len = 0;
        bool ok = rpc_get_array("old", params, &arr, &len) && len <= sg->count
            && cbor_value_enter_container(&arr, &item) == CborNoError;
        for (size_t i = 0; ok && i < len; ++i) {
            uint64_t v = 0;
            ok = cbor_value_is_unsigned_integer(&item) && cbor_value_get_uint64(&item, &v) == CborNoError
                && cbor_value_advance(&item) == CborNoError && v >= 1 && v <= sg->n && keychain_slot_has_old((uint8_t)v);
            size_t j = 0;
            while (ok && j < sg->count && sg->slots[j] != v) {
                ++j;
            }
            ok = ok && j < sg->count && !sg->old[j]; // a signer, and not named twice
            if (ok) {
                sg->old[j] = true;
            }
        }
        if (!ok) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid old");
            return false;
        }
    }
    if (rpc_has_field_data("ae_host_commitments", params)) {
        if (!get_commitments(process, params, sg)) {
            return false;
        }
    } else if (sg->count == 1 && rpc_get_n_bytes("ae_host_commitment", params, AUTH_COMMITMENT_LEN, sg->host_commitment[0])) {
        sg->multi = false;
    } else {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_commitment");
        return false;
    }
    return true;
}

// Show every page; false (and the request rejected) unless the user accepts
static bool approve(jade_process_t* process, const auth_request_t* req)
{
    if (!auth_pages_count(req)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Request cannot be displayed");
        return false;
    }
    if (!show_authority_request_activity(req)) {
        jade_process_reject_message(process, CBOR_RPC_USER_CANCELLED, "User declined");
        return false;
    }
    display_processing_message_activity();
    return true;
}

// A mark is the start of a public key of the seed's, at a context that is no recognizer's: a computer that saw it
// before knows the seed again, and notices when it was replaced or when other words were restored.
#define SEED_MARK_CONTEXT "allodial-key.mark"
typedef struct {
    uint8_t now[KEYCHAIN_SLOTS_MAX][AUTH_MARK_LEN];
    uint8_t old[KEYCHAIN_SLOTS_MAX][AUTH_MARK_LEN];
    // and where each comes from (origins.h)
    uint8_t now_origin[KEYCHAIN_SLOTS_MAX];
    uint8_t old_origin[KEYCHAIN_SLOTS_MAX];
    bool checked[KEYCHAIN_SLOTS_MAX];
} seed_marks_t;

static bool get_seed_marks(seed_marks_t* const marks)
{
    for (uint8_t i = 0; i < 2 * keychain_slot_count(); ++i) {
        const uint8_t slot = i / 2 + 1;
        const bool old = i % 2;
        uint8_t key[AUTH_PUBKEY_LEN];
        if (old && !keychain_slot_has_old(slot)) {
            continue;
        }
        if (!authority_owner_pubkey(slot, old, 0, SEED_MARK_CONTEXT, sizeof(SEED_MARK_CONTEXT) - 1, key)) {
            return false;
        }
        memcpy(old ? marks->old[slot - 1] : marks->now[slot - 1], key, AUTH_MARK_LEN);
    }
    keychain_get_origins(marks->now_origin, marks->old_origin);
    for (uint8_t slot = 1; slot <= KEYCHAIN_SLOTS_MAX; ++slot) {
        marks->checked[slot - 1] = keychain_words_checked(slot);
    }
    return true;
}

static void add_marks(CborEncoder* const map, const char* const name, const seed_marks_t* const marks, const bool old)
{
    uint8_t count = 0;
    for (uint8_t slot = 1; slot <= keychain_slot_count(); ++slot) {
        count += !old || keychain_slot_has_old(slot) ? 1 : 0;
    }
    CborEncoder arr;
    CborError cberr = cbor_encode_text_stringz(map, name);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_create_array(map, &arr, count);
    JADE_ASSERT(cberr == CborNoError);
    for (uint8_t slot = 1; slot <= keychain_slot_count(); ++slot) {
        if (!old || keychain_slot_has_old(slot)) {
            cberr = cbor_encode_byte_string(&arr, old ? marks->old[slot - 1] : marks->now[slot - 1], AUTH_MARK_LEN);
            JADE_ASSERT(cberr == CborNoError);
        }
    }
    cberr = cbor_encoder_close_container(map, &arr);
    JADE_ASSERT(cberr == CborNoError);
}

// One byte for each mark, in the same order
static void add_origins(CborEncoder* const map, const char* const name, const seed_marks_t* const marks, const bool old)
{
    uint8_t bytes[KEYCHAIN_SLOTS_MAX];
    size_t count = 0;
    for (uint8_t slot = 1; slot <= keychain_slot_count(); ++slot) {
        if (!old || keychain_slot_has_old(slot)) {
            bytes[count++] = old ? marks->old_origin[slot - 1] : marks->now_origin[slot - 1];
        }
    }
    add_bytes_to_map(map, name, bytes, count);
}

// {slots, threshold, device_only: [slot, ...], old: [slot, ...], marks: [mark, ...], old_marks: [mark, ...],
// origins: bytes, old_origins: bytes, checked: [slot, ...]}: what the key set is, no whole key and nothing to approve
void authority_keyset_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    CborEncoder map, arr;
    CborError cberr = cbor_encoder_create_map(container, &map, 9);
    JADE_ASSERT(cberr == CborNoError);
    add_uint_to_map(&map, "slots", keychain_slot_count());
    add_uint_to_map(&map, "threshold", keychain_threshold());
    uint8_t only = 0;
    for (uint8_t slot = 1; slot <= keychain_slot_count(); ++slot) {
        only += keychain_slot_device_only(slot) ? 1 : 0;
    }
    cberr = cbor_encode_text_stringz(&map, "device_only");
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_create_array(&map, &arr, only);
    JADE_ASSERT(cberr == CborNoError);
    for (uint8_t slot = 1; slot <= keychain_slot_count(); ++slot) {
        if (keychain_slot_device_only(slot)) {
            cberr = cbor_encode_uint(&arr, slot);
            JADE_ASSERT(cberr == CborNoError);
        }
    }
    cberr = cbor_encoder_close_container(&map, &arr);
    JADE_ASSERT(cberr == CborNoError);
    uint8_t old = 0;
    for (uint8_t slot = 1; slot <= keychain_slot_count(); ++slot) {
        old += keychain_slot_has_old(slot) ? 1 : 0;
    }
    cberr = cbor_encode_text_stringz(&map, "old");
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_create_array(&map, &arr, old);
    JADE_ASSERT(cberr == CborNoError);
    for (uint8_t slot = 1; slot <= keychain_slot_count(); ++slot) {
        if (keychain_slot_has_old(slot)) {
            cberr = cbor_encode_uint(&arr, slot);
            JADE_ASSERT(cberr == CborNoError);
        }
    }
    cberr = cbor_encoder_close_container(&map, &arr);
    JADE_ASSERT(cberr == CborNoError);
    add_marks(&map, "marks", (const seed_marks_t*)ctx, false);
    add_marks(&map, "old_marks", (const seed_marks_t*)ctx, true);
    add_origins(&map, "origins", (const seed_marks_t*)ctx, false);
    add_origins(&map, "old_origins", (const seed_marks_t*)ctx, true);
    const bool* const checked = ((const seed_marks_t*)ctx)->checked;
    uint8_t right = 0;
    for (uint8_t slot = 1; slot <= keychain_slot_count(); ++slot) {
        right += checked[slot - 1] ? 1 : 0;
    }
    cberr = cbor_encode_text_stringz(&map, "checked");
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_create_array(&map, &arr, right);
    JADE_ASSERT(cberr == CborNoError);
    for (uint8_t slot = 1; slot <= keychain_slot_count(); ++slot) {
        if (checked[slot - 1]) {
            cberr = cbor_encode_uint(&arr, slot);
            JADE_ASSERT(cberr == CborNoError);
        }
    }
    cberr = cbor_encoder_close_container(&map, &arr);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

void authority_get_keyset_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "authority_get_keyset");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    seed_marks_t* const marks = JADE_CALLOC(1, sizeof(seed_marks_t));
    jade_process_free_on_exit(process, marks);
    if (!get_seed_marks(marks)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        return;
    }
    uint8_t buf[576];
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), marks, authority_keyset_reply);
    JADE_LOGI("Success");
}

// {pubkey, hash_pubkey}
typedef struct {
    uint8_t pubkey[AUTH_PUBKEY_LEN];
    uint8_t hash_pubkey[AUTH_HS_PK_LEN];
} owner_keys_reply_t;

void authority_owner_keys_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const owner_keys_reply_t* const r = (const owner_keys_reply_t*)ctx;
    CborEncoder map;
    CborError cberr = cbor_encoder_create_map(container, &map, 2);
    JADE_ASSERT(cberr == CborNoError);
    add_bytes_to_map(&map, "pubkey", r->pubkey, sizeof(r->pubkey));
    add_bytes_to_map(&map, "hash_pubkey", r->hash_pubkey, sizeof(r->hash_pubkey));
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

void authority_get_pubkey_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "authority_get_pubkey");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet;
    uint8_t slot;
    bool old = false;
    char context[AUTH_CONTEXT_MAX_LEN + 1];
    size_t context_len;
    if (!get_indexes(process, &params, &wallet, NULL) || !get_context(process, &params, context, &context_len)
        || !get_slot(process, &params, &slot)) {
        goto cleanup;
    }
    if (rpc_has_field_data("old", &params)
        && (!rpc_get_bool("old", &params, &old) || (old && !keychain_slot_has_old(slot)))) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid old");
        goto cleanup;
    }
    const auth_request_t req = { .kind = AUTH_REQ_SHARE_KEY,
        .wallet = wallet,
        .context = context,
        .context_len = context_len,
        .slots = keychain_slot_count(),
        .slot = slot,
        .old = old ? (uint16_t)(1u << (slot - 1)) : 0 };
    if (!approve(process, &req)) {
        goto cleanup;
    }

    // The owner key is a pair: the curve key, and the hash-based key the
    // recognizer also stores, so that owner signatures never rest on the curve alone
    owner_keys_reply_t reply;
    if (!authority_owner_slot_keys(slot, old, wallet, context, context_len, reply.pubkey, reply.hash_pubkey)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    uint8_t buf[128];
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &reply, authority_owner_keys_reply);
    JADE_LOGI("Success");

cleanup:
    return;
}

// {chain_code, <key_name>: key}
typedef struct {
    uint8_t chain_code[AUTH_CHAIN_CODE_LEN];
    uint8_t key[AUTH_EC_PUBKEY_LEN];
    size_t key_len;
    const char* key_name;
    bool has_hash_owner;
    uint8_t hash_owner[AUTH_HS_PK_LEN];
} branch_reply_t;

void authority_branch_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const branch_reply_t* const r = (const branch_reply_t*)ctx;

    CborEncoder map;
    CborError cberr = cbor_encoder_create_map(container, &map, r->has_hash_owner ? 3 : 2);
    JADE_ASSERT(cberr == CborNoError);
    add_bytes_to_map(&map, "chain_code", r->chain_code, sizeof(r->chain_code));
    add_bytes_to_map(&map, r->key_name, r->key, r->key_len);
    if (r->has_hash_owner) {
        add_bytes_to_map(&map, "hash_owner", r->hash_owner, sizeof(r->hash_owner));
    }
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

void authority_get_watchonly_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "authority_get_watchonly");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet;
    uint8_t slot;
    if (!get_indexes(process, &params, &wallet, NULL) || !get_slot(process, &params, &slot)) {
        goto cleanup;
    }
    answer_seal_t seal;
    if (!answer_seal_asked(process, &params, &seal)) {
        goto cleanup;
    }
    const auth_request_t req
        = { .kind = AUTH_REQ_WATCHONLY, .wallet = wallet, .slots = keychain_slot_count(), .slot = slot };
    if (!approve(process, &req)) {
        goto cleanup;
    }

    branch_reply_t reply = { .key_len = AUTH_EC_PUBKEY_LEN, .key_name = "pubkey" };
    bool ok = authority_watchonly(slot, wallet, reply.chain_code, reply.key);
    if (ok && authority_contact_names(wallet)) {
        auth_hs_key_t hkey;
        SENSITIVE_PUSH(&hkey, sizeof(hkey));
        ok = authority_contact_hashkey(slot, false, wallet, &hkey);
        auth_hs_public(&hkey, reply.hash_owner);
        reply.has_hash_owner = true;
        SENSITIVE_POP(&hkey);
    }
    if (!ok) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    uint8_t buf[224];
    answer_seal_reply(process, &seal, "authority_get_watchonly", buf, sizeof(buf), &reply, authority_branch_reply);
    JADE_LOGI("Success");

cleanup:
    return;
}

// {branches: [[chain_code, privkey], ...]}, one per seed in slot order
typedef struct {
    uint8_t n;
    uint8_t chain_code[AUTH_SLOTS_MAX][AUTH_CHAIN_CODE_LEN];
    uint8_t key[AUTH_SLOTS_MAX][AUTH_PRIVKEY_LEN];
} branches_reply_t;

void authority_branches_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const branches_reply_t* const r = (const branches_reply_t*)ctx;
    CborEncoder map, arr, pair;
    CborError cberr = cbor_encoder_create_map(container, &map, 1);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encode_text_stringz(&map, "branches");
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_create_array(&map, &arr, r->n);
    JADE_ASSERT(cberr == CborNoError);
    for (uint8_t i = 0; i < r->n; ++i) {
        cberr = cbor_encoder_create_array(&arr, &pair, 2);
        JADE_ASSERT(cberr == CborNoError);
        cberr = cbor_encode_byte_string(&pair, r->chain_code[i], AUTH_CHAIN_CODE_LEN);
        JADE_ASSERT(cberr == CborNoError);
        cberr = cbor_encode_byte_string(&pair, r->key[i], AUTH_PRIVKEY_LEN);
        JADE_ASSERT(cberr == CborNoError);
        cberr = cbor_encoder_close_container(&arr, &pair);
        JADE_ASSERT(cberr == CborNoError);
    }
    cberr = cbor_encoder_close_container(&map, &arr);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

void authority_get_everyday_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "authority_get_everyday");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet, generation;
    if (!get_indexes(process, &params, &wallet, &generation)) {
        goto cleanup;
    }
    answer_seal_t seal;
    if (!answer_seal_asked(process, &params, &seal)) {
        goto cleanup;
    }
    const uint8_t n = keychain_slot_count();
    seed_marks_t* const marks = JADE_CALLOC(1, sizeof(seed_marks_t));
    jade_process_free_on_exit(process, marks);
    if (!get_seed_marks(marks)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    const auth_request_t req = { .kind = AUTH_REQ_EVERYDAY,
        .wallet = wallet,
        .generation = generation,
        .slots = n,
        .marks = (const uint8_t(*)[AUTH_MARK_LEN])marks->now,
        .origins = marks->now_origin };
    if (!approve(process, &req)) {
        goto cleanup;
    }

    // The branch's private key goes to the host: that is the point of this
    // request.  It is on a hardened branch, so it gives away nothing else.
    // With more than one seed there is one branch per seed, and the everyday key needs all of them.
    if (n == 1) {
        branch_reply_t reply = { .key_len = AUTH_PRIVKEY_LEN, .key_name = "privkey" };
        uint8_t buf[160];
        SENSITIVE_PUSH(&reply, sizeof(reply));
        SENSITIVE_PUSH(buf, sizeof(buf));
        if (authority_everyday_branch(1, wallet, generation, reply.chain_code, reply.key)) {
            answer_seal_reply(process, &seal, "authority_get_everyday", buf, sizeof(buf), &reply, authority_branch_reply);
            JADE_LOGI("Success");
        } else {
            jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        }
        SENSITIVE_POP(buf);
        SENSITIVE_POP(&reply);
        goto cleanup;
    }
    branches_reply_t* const reply = JADE_CALLOC(1, sizeof(*reply));
    const size_t buf_len = 64 + ANSWER_SEAL_EXTRA + (size_t)n * (AUTH_CHAIN_CODE_LEN + AUTH_PRIVKEY_LEN + 8);
    uint8_t* const buf = JADE_MALLOC(buf_len);
    SENSITIVE_PUSH(reply, sizeof(*reply));
    SENSITIVE_PUSH(buf, buf_len);
    bool ok = true;
    reply->n = n;
    for (uint8_t slot = 1; ok && slot <= n; ++slot) {
        ok = authority_everyday_branch(slot, wallet, generation, reply->chain_code[slot - 1], reply->key[slot - 1]);
    }
    if (ok) {
        answer_seal_reply(process, &seal, "authority_get_everyday", buf, buf_len, reply, authority_branches_reply);
        JADE_LOGI("Success");
    } else {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
    }
    SENSITIVE_POP(buf);
    SENSITIVE_POP(reply);
    free(buf);
    free(reply);

cleanup:
    return;
}

void authority_password_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    CborEncoder map;
    CborError cberr = cbor_encoder_create_map(container, &map, 1);
    JADE_ASSERT(cberr == CborNoError);
    add_bytes_to_map(&map, "key", (const uint8_t*)ctx, AUTH_PRIVKEY_LEN);
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

// What a password or the key of a file is made of: all the seeds, or for one from before some were added the first ones, and
// for one from before a seed was replaced the old ones.  'olds' has a bit for each of those
static bool get_origin(jade_process_t* process, const CborValue* params, uint8_t* seeds, uint16_t* olds)
{
    uint32_t n = keychain_slot_count();
    if (rpc_has_field_data("seeds", params)
        && (!rpc_get_uint32("seeds", params, &n) || n < 1 || n > keychain_slot_count())) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid seeds");
        return false;
    }
    *seeds = (uint8_t)n;
    *olds = 0;
    for (uint8_t slot = 1; slot <= n; ++slot) {
        *olds |= keychain_slot_has_old(slot) ? (uint16_t)(1u << (slot - 1)) : 0;
    }
    bool old = false;
    if (rpc_has_field_data("old", params) && (!rpc_get_bool("old", params, &old) || (old && !*olds))) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid old");
        return false;
    }
    *olds = old ? *olds : 0;
    return true;
}

void authority_get_password_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "authority_get_password");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet, number;
    char site[AUTH_CONTEXT_MAX_LEN + 1];
    size_t site_len;
    if (!get_indexes(process, &params, &wallet, NULL)) {
        goto cleanup;
    }
    if (!get_text(&params, "site", site, AUTH_CONTEXT_MAX_LEN, &site_len) || !auth_context_valid(site, site_len)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid site");
        goto cleanup;
    }
    if (!rpc_get_uint32("number", &params, &number) || number > AUTH_PASSWORD_NUMBER_MAX) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid number");
        goto cleanup;
    }
    uint8_t seeds;
    uint16_t olds;
    if (!get_origin(process, &params, &seeds, &olds)) {
        goto cleanup;
    }
    answer_seal_t seal;
    if (!answer_seal_asked(process, &params, &seal)) {
        goto cleanup;
    }
    const auth_request_t req = { .kind = AUTH_REQ_PASSWORD,
        .wallet = wallet,
        .context = site,
        .context_len = site_len,
        .sequence = number,
        .slots = keychain_slot_count(),
        .old = olds,
        .seeds = seeds };
    if (!approve(process, &req)) {
        goto cleanup;
    }

    // On a hardened path of its own: it gives away no other password and no key
    uint8_t key[AUTH_PRIVKEY_LEN];
    uint8_t buf[160];
    SENSITIVE_PUSH(key, sizeof(key));
    SENSITIVE_PUSH(buf, sizeof(buf));
    if (authority_password_key(seeds, olds != 0, wallet, site, site_len, number, key)) {
        answer_seal_reply(process, &seal, "authority_get_password", buf, sizeof(buf), key, authority_password_reply);
        JADE_LOGI("Success");
    } else {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
    }
    SENSITIVE_POP(buf);
    SENSITIVE_POP(key);

cleanup:
    return;
}

void authority_get_lock_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "authority_get_lock");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet;
    char name[AUTH_CONTEXT_MAX_LEN + 1], label[AUTH_LABEL_MAX_LEN + 1];
    uint8_t id[AUTH_LOCK_ID_LEN];
    size_t name_len, label_len, id_len = 0;
    if (!get_indexes(process, &params, &wallet, NULL)) {
        goto cleanup;
    }
    if (!get_text(&params, "name", name, AUTH_CONTEXT_MAX_LEN, &name_len) || !auth_context_valid(name, name_len)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid name");
        goto cleanup;
    }
    rpc_get_bytes("id", sizeof(id), &params, id, &id_len);
    if (id_len != sizeof(id)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid id");
        goto cleanup;
    }
    if (!get_text(&params, "label", label, AUTH_LABEL_MAX_LEN, &label_len) || !auth_label_valid(label, label_len)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid label");
        goto cleanup;
    }
    uint8_t seeds;
    uint16_t olds;
    if (!get_origin(process, &params, &seeds, &olds)) {
        goto cleanup;
    }
    answer_seal_t seal;
    if (!answer_seal_asked(process, &params, &seal)) {
        goto cleanup;
    }
    const auth_request_t req = { .kind = AUTH_REQ_LOCK,
        .wallet = wallet,
        .context = name,
        .context_len = name_len,
        .message = label,
        .message_len = label_len,
        .slots = keychain_slot_count(),
        .old = olds,
        .seeds = seeds };
    if (!approve(process, &req)) {
        goto cleanup;
    }

    // On a hardened path of its own, which the label is part of: it opens no other file, and none with another label
    uint8_t key[AUTH_PRIVKEY_LEN];
    uint8_t buf[160];
    SENSITIVE_PUSH(key, sizeof(key));
    SENSITIVE_PUSH(buf, sizeof(buf));
    if (authority_lock_key(seeds, olds != 0, wallet, name, name_len, id, label, label_len, key)) {
        answer_seal_reply(process, &seal, "authority_get_lock", buf, sizeof(buf), key, authority_password_reply);
        JADE_LOGI("Success");
    } else {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
    }
    SENSITIVE_POP(buf);
    SENSITIVE_POP(key);

cleanup:
    return;
}

typedef struct {
    uint8_t id[AUTH_PASSKEY_ID_LEN];
    uint8_t pubkey[AUTH_PASSKEY_PUBKEY_LEN];
    uint8_t data[AUTH_PASSKEY_DATA_LEN];
    uint8_t sig[AUTH_PASSKEY_SIG_MAX];
    size_t pubkey_len, sig_len; // 0: not in the reply
} passkey_reply_t;

void authority_passkey_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const passkey_reply_t* const r = ctx;
    CborEncoder map;
    CborError cberr = cbor_encoder_create_map(container, &map, r->sig_len ? 3 : r->pubkey_len ? 2 : 1);
    JADE_ASSERT(cberr == CborNoError);
    add_bytes_to_map(&map, "id", r->id, sizeof(r->id));
    if (r->pubkey_len) {
        add_bytes_to_map(&map, "pubkey", r->pubkey, r->pubkey_len);
    }
    if (r->sig_len) {
        add_bytes_to_map(&map, "data", r->data, sizeof(r->data));
        add_bytes_to_map(&map, "signature", r->sig, r->sig_len);
    }
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

// A list of ids.  A site's other ones, of another length, are not ours and the host leaves them out
static bool get_passkey_ids(const CborValue* params, const char* field, uint8_t ids[][AUTH_PASSKEY_ID_LEN], size_t* n)
{
    CborValue arr, item;
    size_t len = 0;
    *n = 0;
    if (!rpc_get_array(field, params, &arr, &len) || len > AUTH_PASSKEY_IDS_MAX
        || cbor_value_enter_container(&arr, &item) != CborNoError) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        size_t size = 0;
        if (!cbor_value_is_byte_string(&item) || cbor_value_calculate_string_length(&item, &size) != CborNoError
            || size != AUTH_PASSKEY_ID_LEN || cbor_value_copy_byte_string(&item, ids[i], &size, &item) != CborNoError
            || size != AUTH_PASSKEY_ID_LEN) {
            return false;
        }
    }
    *n = len;
    return true;
}

static bool get_site(jade_process_t* process, const CborValue* params, char site[AUTH_CONTEXT_MAX_LEN + 1], size_t* len)
{
    if (!get_text(params, "site", site, AUTH_CONTEXT_MAX_LEN, len) || !auth_context_valid(site, *len)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid site");
        return false;
    }
    return true;
}

void authority_new_passkey_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "authority_new_passkey");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    // before anything that goes to the end, which frees it
    uint8_t(*const ids)[AUTH_PASSKEY_ID_LEN] = JADE_MALLOC(AUTH_PASSKEY_IDS_MAX * AUTH_PASSKEY_ID_LEN);
    GET_MSG_PARAMS(process);

    uint32_t wallet;
    char site[AUTH_CONTEXT_MAX_LEN + 1];
    size_t site_len, n = 0;
    passkey_reply_t reply = { 0 };
    uint8_t buf[256];
    if (!get_indexes(process, &params, &wallet, NULL) || !get_site(process, &params, site, &site_len)) {
        goto cleanup;
    }
    if (rpc_has_field_data("exclude", &params) && !get_passkey_ids(&params, "exclude", ids, &n)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ids");
        goto cleanup;
    }
    auth_passkey_origin_t origin;
    bool ok = true;
    const size_t found = authority_passkey_find(wallet, site, site_len, ids, n, &origin, &ok);
    if (ok && found < n && !origin.old && origin.seeds == keychain_slot_count()) {
        // The account there has one of ours already, and a second would be of no use.  One made before a seed was
        // replaced or added does not count: this may be what is to take its place
        memcpy(reply.id, ids[found], sizeof(reply.id));
        jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &reply, authority_passkey_reply);
        goto cleanup;
    }
    const auth_request_t req = { .kind = AUTH_REQ_PASSKEY_NEW,
        .wallet = wallet,
        .context = site,
        .context_len = site_len,
        .slots = keychain_slot_count() };
    if (ok && !approve(process, &req)) {
        goto cleanup;
    }
    if (ok && authority_passkey_new(wallet, site, site_len, reply.id, reply.pubkey)) {
        reply.pubkey_len = sizeof(reply.pubkey);
        jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &reply, authority_passkey_reply);
        JADE_LOGI("Success");
    } else {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to make passkey");
    }

cleanup:
    free(ids);
}

void authority_use_passkey_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "authority_use_passkey");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    // before anything that goes to the end, which frees it
    uint8_t(*const ids)[AUTH_PASSKEY_ID_LEN] = JADE_MALLOC(AUTH_PASSKEY_IDS_MAX * AUTH_PASSKEY_ID_LEN);
    GET_MSG_PARAMS(process);

    uint32_t wallet;
    char site[AUTH_CONTEXT_MAX_LEN + 1];
    size_t site_len, n = 0, hash_len = 0;
    const uint8_t* hash = NULL;
    uint8_t client_hash[SHA256_LEN];
    passkey_reply_t reply = { 0 };
    uint8_t buf[256];
    if (!get_indexes(process, &params, &wallet, NULL) || !get_site(process, &params, site, &site_len)) {
        goto cleanup;
    }
    rpc_get_bytes_ptr("client_hash", &params, &hash, &hash_len);
    if (!hash || hash_len != sizeof(client_hash)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid client_hash");
        goto cleanup;
    }
    memcpy(client_hash, hash, sizeof(client_hash)); // the message buffer is reused while the screen waits
    if (!get_passkey_ids(&params, "ids", ids, &n) || !n) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ids");
        goto cleanup;
    }
    auth_passkey_origin_t origin = { 0 };
    bool ok = true;
    const size_t found = authority_passkey_find(wallet, site, site_len, ids, n, &origin, &ok);
    if (ok && found == n) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "No passkey of this device");
        goto cleanup;
    }
    const auth_request_t req = { .kind = AUTH_REQ_PASSKEY_USE,
        .wallet = wallet,
        .context = site,
        .context_len = site_len,
        .slots = keychain_slot_count(),
        .old = origin.old };
    if (ok && !approve(process, &req)) {
        goto cleanup;
    }
    if (ok
        && authority_passkey_sign(
            wallet, site, site_len, &origin, ids[found], client_hash, reply.data, reply.sig, &reply.sig_len)) {
        memcpy(reply.id, ids[found], sizeof(reply.id));
        jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &reply, authority_passkey_reply);
        JADE_LOGI("Success");
    } else {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to sign");
    }

cleanup:
    free(ids);
}

typedef struct {
    uint8_t pubkey[AUTH_EC_PUBKEY_LEN];
    uint8_t signer_commitment[AUTH_SIGNER_COMMITMENT_LEN];
    uint8_t id[AUTH_HASH_LEN];
    uint8_t sig[AUTH_SIG_LEN];
    enum { PLC_KEY, PLC_COMMIT, PLC_SIGNATURE } what;
    bool asked; // whether others of its keys are in a record, and which
    uint8_t n_earlier;
    auth_text_t earlier[AUTH_PLC_KEYS_MAX];
} plc_reply_t;

void authority_plc_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const plc_reply_t* const r = ctx;
    CborEncoder map;
    CborError cberr = cbor_encoder_create_map(container, &map, r->what == PLC_COMMIT ? 3 : r->asked ? 2 : 1);
    JADE_ASSERT(cberr == CborNoError);
    if (r->what == PLC_SIGNATURE) {
        add_bytes_to_map(&map, "signature", r->sig, sizeof(r->sig));
    } else {
        add_bytes_to_map(&map, "pubkey", r->pubkey, sizeof(r->pubkey));
    }
    if (r->what == PLC_COMMIT) {
        add_bytes_to_map(&map, "signer_commitment", r->signer_commitment, sizeof(r->signer_commitment));
        add_bytes_to_map(&map, "id", r->id, sizeof(r->id));
    }
    if (r->asked) {
        cberr = cbor_encode_text_stringz(&map, "earlier");
        JADE_ASSERT(cberr == CborNoError);
        CborEncoder keys;
        cberr = cbor_encoder_create_array(&map, &keys, r->n_earlier);
        JADE_ASSERT(cberr == CborNoError);
        for (uint8_t i = 0; i < r->n_earlier; ++i) {
            cberr = cbor_encode_text_string(&keys, r->earlier[i].s, r->earlier[i].len);
            JADE_ASSERT(cberr == CborNoError);
        }
        cberr = cbor_encoder_close_container(&map, &keys);
        JADE_ASSERT(cberr == CborNoError);
    }
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

static bool get_did(jade_process_t* process, const CborValue* params, char did[AUTH_PLC_DID_LEN + 1])
{
    size_t len = 0;
    if (!get_text(params, "did", did, AUTH_PLC_DID_LEN, &len) || !auth_plc_did_valid(did, len)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid did");
        return false;
    }
    return true;
}

// An operation of the parameters: a copy, as the message buffer is reused, and what it says, which points into it
typedef struct {
    uint8_t* data;
    size_t len;
    auth_plc_op_t op;
} plc_given_t;

static bool get_plc_op(const CborValue* params, const char* field, plc_given_t* out)
{
    const uint8_t* data = NULL;
    size_t len = 0;
    rpc_get_bytes_ptr(field, params, &data, &len);
    if (!data || !len || len > AUTH_PLC_OP_MAX) {
        return false;
    }
    out->data = JADE_MALLOC(len);
    memcpy(out->data, data, len);
    out->len = len;
    return auth_plc_parse(out->data, len, &out->op);
}

void authority_get_plc_key_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "authority_get_plc_key");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    // before anything that goes to the end, which frees it
    plc_given_t* const from = JADE_CALLOC(1, sizeof(plc_given_t));
    GET_MSG_PARAMS(process);

    uint32_t wallet;
    char did[AUTH_PLC_DID_LEN + 1];
    if (!get_indexes(process, &params, &wallet, NULL) || !get_did(process, &params, did)) {
        goto cleanup;
    }
    const bool asked = rpc_has_field_data("from", &params);
    if (asked && !get_plc_op(&params, "from", from)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid operation");
        goto cleanup;
    }
    const auth_request_t req = { .kind = AUTH_REQ_PLC_KEY,
        .wallet = wallet,
        .context = did,
        .context_len = AUTH_PLC_DID_LEN,
        .slots = keychain_slot_count() };
    if (!approve(process, &req)) {
        goto cleanup;
    }
    const auth_plc_origin_t origin = { .seeds = keychain_slot_count(), .old = 0 };
    plc_reply_t reply = { .what = PLC_KEY };
    char text[AUTH_PLC_KEY_MAX + 1];
    uint8_t buf[128 + AUTH_PLC_KEYS_MAX * (AUTH_PLC_KEY_MAX + 2)];
    if (authority_plc_pubkey(&origin, wallet, did, AUTH_PLC_DID_LEN, reply.pubkey, text)) {
        if (asked) {
            const auth_text_t mine = { .s = text, .len = strlen(text) };
            auth_plc_origin_t newest;
            uint8_t at[AUTH_PLC_KEYS_MAX];
            const uint8_t n = authority_plc_find(&from->op, wallet, did, AUTH_PLC_DID_LEN, &newest, at);
            reply.asked = true;
            for (uint8_t i = 0; i < n; ++i) {
                if (!auth_text_same(&from->op.keys[at[i]], &mine)) {
                    reply.earlier[reply.n_earlier++] = from->op.keys[at[i]];
                }
            }
        }
        jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &reply, authority_plc_reply);
        JADE_LOGI("Success");
    } else {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
    }

cleanup:
    free(from->data);
    free(from);
}

// One answer for all, or a program could find out with nobody looking whether a public account is this device's
static const char PLC_REFUSED[] = "This device has no key there, or its key does not come first, or an old one of its would stay";

void authority_sign_plc_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "authority_sign_plc");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    const jade_msg_source_t source = process->ctx.source;
    // before anything that goes to the end, which frees them
    plc_given_t* const given = JADE_CALLOC(2, sizeof(plc_given_t));
    plc_given_t* const from = given;
    plc_given_t* const to = given + 1;
    GET_MSG_PARAMS(process);

    uint32_t wallet;
    char did[AUTH_PLC_DID_LEN + 1];
    uint8_t host_commitment[AUTH_COMMITMENT_LEN];
    plc_reply_t reply = { .what = PLC_COMMIT };
    uint8_t buf[256];
    if (!get_indexes(process, &params, &wallet, NULL) || !get_did(process, &params, did)) {
        goto cleanup;
    }
    if (!rpc_get_n_bytes("ae_host_commitment", &params, sizeof(host_commitment), host_commitment)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_commitment");
        goto cleanup;
    }
    if (!get_plc_op(&params, "from", from) || !from->op.sig.len || !get_plc_op(&params, "to", to) || to->op.sig.len) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid operation");
        goto cleanup;
    }
    // The new one names the old one, so it is good for a record that has just that before it, and the differences
    // that are shown are all there are
    char cid[AUTH_PLC_CID_LEN + 1];
    uint8_t hash[SHA256_LEN];
    JADE_WALLY_VERIFY(wally_sha256(from->data, from->len, hash, sizeof(hash)));
    auth_plc_cid(hash, cid);
    const auth_text_t prev = { .s = cid, .len = AUTH_PLC_CID_LEN };
    if (!auth_text_same(&prev, &to->op.prev)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Not the next operation");
        goto cleanup;
    }
    // This device's key: in the old one, or its signature is worth nothing, and before all others in the new one
    display_processing_message_activity(); // with many seeds the search takes long
    const auth_plc_origin_t now = { .seeds = keychain_slot_count(), .old = 0 };
    auth_plc_origin_t origin = now;
    uint8_t at[AUTH_PLC_KEYS_MAX];
    const uint8_t n_own = authority_plc_find(&from->op, wallet, did, AUTH_PLC_DID_LEN, &origin, at);
    uint8_t pubkey_now[AUTH_EC_PUBKEY_LEN];
    char key_from[AUTH_PLC_KEY_MAX + 1], key_to[AUTH_PLC_KEY_MAX + 1];
    if (!authority_plc_pubkey(&origin, wallet, did, AUTH_PLC_DID_LEN, reply.pubkey, key_from)
        || !authority_plc_pubkey(&now, wallet, did, AUTH_PLC_DID_LEN, pubkey_now, key_to)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    JADE_WALLY_VERIFY(wally_sha256(to->data, to->len, reply.id, sizeof(reply.id)));
    const auth_request_t req = { .kind = AUTH_REQ_PLC,
        .wallet = wallet,
        .context = did,
        .context_len = AUTH_PLC_DID_LEN,
        .hash = reply.id,
        .slots = keychain_slot_count(),
        .plc_from = &from->op,
        .plc_to = &to->op,
        .plc_key_from = { .s = key_from, .len = strlen(key_from) },
        .plc_key_to = { .s = key_to, .len = strlen(key_to) } };
    if (!n_own || !auth_text_same(&to->op.keys[0], &req.plc_key_to)) {      // only now, as the time it takes tells too
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, PLC_REFUSED);
        goto cleanup;
    }
    // The screen says that it takes the place of the old one, whose seed somebody may have
    for (uint8_t i = 0; i < n_own; ++i) {
        const auth_text_t* const own = &from->op.keys[at[i]];
        if (!auth_text_same(own, &req.plc_key_to) && auth_plc_key_index(&to->op, own) < to->op.n_keys) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, PLC_REFUSED);
            goto cleanup;
        }
    }
    if (!approve(process, &req)) {
        goto cleanup;
    }

    if (!authority_plc_commit(
            &origin, wallet, did, AUTH_PLC_DID_LEN, reply.id, host_commitment, reply.signer_commitment)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to commit");
        goto cleanup;
    }
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &reply, authority_plc_reply);

    // Second message: the host reveals its entropy
    jade_process_load_in_message_from(process, source);
    if (!IS_CURRENT_MESSAGE(process, "authority_signature")) {
        jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Expecting 'authority_signature'");
        goto cleanup;
    }
    uint8_t host_entropy[AUTH_ENTROPY_LEN];
    {
        GET_MSG_PARAMS(process);
        if (!rpc_get_n_bytes("ae_host_entropy", &params, sizeof(host_entropy), host_entropy)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_entropy");
            goto cleanup;
        }
    }
    if (!authority_plc_sign(
            &origin, wallet, did, AUTH_PLC_DID_LEN, reply.id, host_commitment, host_entropy, reply.sig)) {
        jade_process_reject_message(
            process, CBOR_RPC_BAD_PARAMETERS, "Entropy does not match commitment, or signature check failed");
        goto cleanup;
    }
    reply.what = PLC_SIGNATURE;
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &reply, authority_plc_reply);
    JADE_LOGI("Success");

cleanup:
    free(from->data);
    free(to->data);
    free(given);
}

// What the device says before the signatures: id, its commitments and keys, and what the request adds
typedef struct {
    uint8_t count; // signers
    bool multi; // list shape (see the header comment)
    uint8_t signer_commitment[AUTH_SLOTS_MAX][AUTH_SIGNER_COMMITMENT_LEN];
    uint8_t hash_rdev[AUTH_SLOTS_MAX][AUTH_HS_N];
    uint8_t pubkey[AUTH_SLOTS_MAX][AUTH_PUBKEY_LEN]; // the signers'
    uint8_t hash_pubkey[AUTH_SLOTS_MAX][AUTH_HS_PK_LEN];
    uint8_t id[AUTH_HASH_LEN];
    bool has_everyday;
    uint8_t everyday[AUTH_EVERYDAY_LEN];
    // sign-up with more than one seed, and a move: the keys of every slot, in slot order, and the key set they make
    bool has_key_set;
    uint8_t n;
    uint8_t threshold;
    uint8_t key_set[AUTH_HASH_LEN];
    uint8_t all_pubkey[AUTH_SLOTS_MAX][AUTH_PUBKEY_LEN];
    uint8_t all_hash_pubkey[AUTH_SLOTS_MAX][AUTH_HS_PK_LEN];
    // swap: the new keys of the slot
    bool has_slot_keys;
    uint8_t slot_pubkey[AUTH_PUBKEY_LEN];
    uint8_t slot_hash_pubkey[AUTH_HS_PK_LEN];
} commit_reply_t;

static void encode_key_pair(CborEncoder* arr, const uint8_t* pubkey, const uint8_t* hash_pubkey)
{
    CborEncoder pair;
    CborError cberr = cbor_encoder_create_array(arr, &pair, 2);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encode_byte_string(&pair, pubkey, AUTH_PUBKEY_LEN);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encode_byte_string(&pair, hash_pubkey, AUTH_HS_PK_LEN);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_close_container(arr, &pair);
    JADE_ASSERT(cberr == CborNoError);
}

void authority_commit_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const commit_reply_t* const r = (const commit_reply_t*)ctx;

    CborEncoder map;
    size_t fields = 5;
    if (r->multi) {
        fields = 3 + (r->has_key_set ? 2 : 0);
    }
    fields += (r->has_everyday ? 2 : 0) + (r->has_slot_keys ? 1 : 0);
    CborError cberr = cbor_encoder_create_map(container, &map, fields);
    JADE_ASSERT(cberr == CborNoError);
    if (!r->multi) {
        add_bytes_to_map(&map, "signer_commitment", r->signer_commitment[0], AUTH_SIGNER_COMMITMENT_LEN);
        add_bytes_to_map(&map, "hash_rdev", r->hash_rdev[0], AUTH_HS_N);
        add_bytes_to_map(&map, "hash_pubkey", r->hash_pubkey[0], AUTH_HS_PK_LEN);
        add_bytes_to_map(&map, "pubkey", r->pubkey[0], AUTH_PUBKEY_LEN);
    } else {
        CborEncoder arr, pair;
        cberr = cbor_encode_text_stringz(&map, "signing");
        JADE_ASSERT(cberr == CborNoError);
        cberr = cbor_encoder_create_array(&map, &arr, r->count);
        JADE_ASSERT(cberr == CborNoError);
        for (uint8_t i = 0; i < r->count; ++i) {
            cberr = cbor_encoder_create_array(&arr, &pair, 2);
            JADE_ASSERT(cberr == CborNoError);
            cberr = cbor_encode_byte_string(&pair, r->signer_commitment[i], AUTH_SIGNER_COMMITMENT_LEN);
            JADE_ASSERT(cberr == CborNoError);
            cberr = cbor_encode_byte_string(&pair, r->hash_rdev[i], AUTH_HS_N);
            JADE_ASSERT(cberr == CborNoError);
            cberr = cbor_encoder_close_container(&arr, &pair);
            JADE_ASSERT(cberr == CborNoError);
        }
        cberr = cbor_encoder_close_container(&map, &arr);
        JADE_ASSERT(cberr == CborNoError);

        // The keys: every slot's for a sign-up or a move (the host needs them all for the key set), else the signers'
        const uint8_t keys = r->has_key_set ? r->n : r->count;
        cberr = cbor_encode_text_stringz(&map, "keys");
        JADE_ASSERT(cberr == CborNoError);
        cberr = cbor_encoder_create_array(&map, &arr, keys);
        JADE_ASSERT(cberr == CborNoError);
        for (uint8_t i = 0; i < keys; ++i) {
            if (r->has_key_set) {
                encode_key_pair(&arr, r->all_pubkey[i], r->all_hash_pubkey[i]);
            } else {
                encode_key_pair(&arr, r->pubkey[i], r->hash_pubkey[i]);
            }
        }
        cberr = cbor_encoder_close_container(&map, &arr);
        JADE_ASSERT(cberr == CborNoError);
        if (r->has_key_set) {
            add_uint_to_map(&map, "threshold", r->threshold);
            add_bytes_to_map(&map, "key_set", r->key_set, sizeof(r->key_set));
        }
    }
    add_bytes_to_map(&map, "id", r->id, sizeof(r->id));
    if (r->has_everyday) {
        add_bytes_to_map(&map, "everyday_pubkey", r->everyday, AUTH_PUBKEY_LEN);
        add_bytes_to_map(&map, "everyday_hash", r->everyday + AUTH_PUBKEY_LEN, AUTH_HS_PK_LEN);
    }
    if (r->has_slot_keys) {
        CborEncoder arr;
        cberr = cbor_encode_text_stringz(&map, "slot_keys");
        JADE_ASSERT(cberr == CborNoError);
        cberr = cbor_encoder_create_array(&map, &arr, 1);
        JADE_ASSERT(cberr == CborNoError);
        encode_key_pair(&arr, r->slot_pubkey, r->slot_hash_pubkey);
        cberr = cbor_encoder_close_container(&map, &arr);
        JADE_ASSERT(cberr == CborNoError);
    }
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

#define HASH_SIG_PART_LEN 2048
#define HASH_SIG_PARTS ((AUTH_HS_SIG_LEN + HASH_SIG_PART_LEN - 1) / HASH_SIG_PART_LEN)

// {signature, hash_signature_parts} and, over QR only, {..., hash_signature}; with the list shape
// {signatures: [...], hash_signature_parts}
typedef struct {
    uint8_t count;
    bool multi;
    uint8_t signature[AUTH_SLOTS_MAX][AUTH_SIG_LEN];
    uint8_t digest[AUTH_SLOTS_MAX][SHA256_LEN]; // of each hash signature as it was made the first time, not sent
    const uint8_t* hash_signature; // the whole hash signature, or NULL to have it fetched in parts
} signature_reply_t;

void authority_signature_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const signature_reply_t* const r = (const signature_reply_t*)ctx;
    CborEncoder map;
    CborError cberr = cbor_encoder_create_map(container, &map, r->hash_signature ? 3 : 2);
    JADE_ASSERT(cberr == CborNoError);
    if (!r->multi) {
        add_bytes_to_map(&map, "signature", r->signature[0], AUTH_SIG_LEN);
    } else {
        CborEncoder arr;
        cberr = cbor_encode_text_stringz(&map, "signatures");
        JADE_ASSERT(cberr == CborNoError);
        cberr = cbor_encoder_create_array(&map, &arr, r->count);
        JADE_ASSERT(cberr == CborNoError);
        for (uint8_t i = 0; i < r->count; ++i) {
            cberr = cbor_encode_byte_string(&arr, r->signature[i], AUTH_SIG_LEN);
            JADE_ASSERT(cberr == CborNoError);
        }
        cberr = cbor_encoder_close_container(&map, &arr);
        JADE_ASSERT(cberr == CborNoError);
    }
    add_uint_to_map(&map, "hash_signature_parts", HASH_SIG_PARTS);
    if (r->hash_signature) {
        add_bytes_to_map(&map, "hash_signature", r->hash_signature, AUTH_HS_SIG_LEN);
    }
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

#ifdef CONFIG_LIBJADE
uint32_t authority_no_memory_in = 0; // only for tests: the block whose count from now this is can't be had.  0: none
#endif

// NULL if there is no memory, unlike the device's own calls, which restart it then
static void* room(const size_t len, const bool large)
{
#ifdef CONFIG_LIBJADE
    if (authority_no_memory_in && --authority_no_memory_in == 0) {
        return NULL;
    }
#endif
    return large ? heap_caps_malloc_prefer(len, 2, MALLOC_CAP_DEFAULT | MALLOC_CAP_SPIRAM, MALLOC_CAP_DEFAULT) : malloc(len);
}

// All the memory that an exchange takes from its first reply to its last
typedef struct {
    auth_hs_sig_t hsig; // in pieces, since a board without PSRAM may not have 17 KB in one block
    uint8_t part[HASH_SIG_PART_LEN];
    signature_reply_t reply;
    uint8_t* buf; // for the replies
    size_t buf_len;
    uint8_t* whole; // over QR only: the whole signature, which goes into one reply
} signing_room_t;

#define HASH_SIG_SCREEN 4096 // left free for the screen with the bar

static void signing_room_free(signing_room_t* r)
{
    if (r) {
        auth_hs_wipe(&r->hsig);
        for (size_t i = 0; i < AUTH_HS_PIECES; ++i) {
            free(r->hsig.piece[i]);
        }
        free(r->buf);
        free(r->whole);
        free(r);
    }
}

// NULL if there isn't enough, and then nothing is left behind
static signing_room_t* signing_room(const size_t buf_len, const bool whole)
{
    void* const screen = room(HASH_SIG_SCREEN, false);
    signing_room_t* const r = room(sizeof(*r), false);
    bool ok = screen && r;
    if (r) {
        memset(r, 0, sizeof(*r));
        r->buf_len = whole ? AUTH_HS_SIG_LEN + 256 : buf_len > HASH_SIG_PART_LEN + 128 ? buf_len : HASH_SIG_PART_LEN + 128;
        for (size_t i = 0; ok && i < AUTH_HS_PIECES; ++i) {
            r->hsig.piece[i] = room(auth_hs_piece_len(i), false);
            ok = r->hsig.piece[i] != NULL;
        }
        if (ok) {
            r->buf = room(r->buf_len, whole);
            r->whole = whole ? room(AUTH_HS_SIG_LEN, true) : NULL;
            ok = r->buf && (r->whole || !whole);
        }
    }
    free(screen);
    if (!ok) {
        signing_room_free(r);
        return NULL;
    }
    return r;
}

// One bar over everything that is made: each signer's hash-based signature, twice
typedef struct {
    progress_bar_t bar;
    unsigned runs, run;
} signing_bar_t;

static void signing_step(void* ctx, const unsigned done, const unsigned of)
{
    signing_bar_t* const b = ctx;
    update_progress_bar(&b->bar, b->runs * of, b->run * of + done);
}

// The hash-based signature of signer i on reply->id into 'hsig': made for the first time and checked against its public key,
// or made again and compared (authority_hashsig.h).  Nothing of it may go out before both have been done.
#define HASH_SIG_WRONG "The signature didn't come out right. Try again."
static bool hash_sign_one(const signing_t* sg, const uint32_t wallet, const char* context, const size_t context_len,
    const commit_reply_t* reply, const uint8_t host_entropy[AUTH_ENTROPY_LEN], const size_t i,
    const auth_hs_sig_t* hsig, const bool again, uint8_t digest[SHA256_LEN], signing_bar_t* bar)
{
    auth_hs_key_t hkey;
    SENSITIVE_PUSH(&hkey, sizeof(hkey));
    uint8_t r[AUTH_HS_N];
    bool ok = authority_owner_hashkey(sg->slots[i], sg->old[i], wallet, context, context_len, &hkey);
    if (ok) {
        auth_hs_randomizer(reply->hash_rdev[i], host_entropy, r);
        const auth_hs_progress_t progress = { .step = signing_step, .ctx = bar };
        ok = again ? auth_hs_sign_again(&hkey, reply->id, sizeof(reply->id), r, hsig, digest, &progress)
                   : auth_hs_sign_first(&hkey, reply->hash_pubkey[i], reply->id, sizeof(reply->id), r, hsig, digest, &progress);
        ++bar->run;
    }
    SENSITIVE_POP(&hkey);
    return ok;
}

// Waits until the computer asks for this part of this signer's signature.  Anything else ends the exchange
static bool hash_part_asked(
    jade_process_t* process, const jade_msg_source_t source, const size_t part, const size_t signer, const bool multi)
{
    jade_process_load_in_message_from(process, source);
    if (!IS_CURRENT_MESSAGE(process, "authority_hash_signature")) {
        jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Expecting 'authority_hash_signature'");
        goto cleanup;
    }
    GET_MSG_PARAMS(process);
    uint32_t asked = UINT32_MAX, which = 0;
    if (rpc_get_uint32("part", &params, &asked) && asked == part
        && (!multi || (rpc_get_uint32("signer", &params, &which) && which == signer))) {
        return true;
    }
    jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Parts are sent in order");

cleanup:
    return false;
}

static void hash_part_reply(jade_process_t* process, signing_room_t* mem, const size_t part)
{
    const size_t off = part * HASH_SIG_PART_LEN;
    const size_t len = AUTH_HS_SIG_LEN - off < HASH_SIG_PART_LEN ? AUTH_HS_SIG_LEN - off : HASH_SIG_PART_LEN;
    auth_hs_read(&mem->hsig, off, len, mem->part);
    const bytes_info_t bytes = { .data = mem->part, .size = len };
    jade_process_reply_to_message_result(&process->ctx, mem->buf, mem->buf_len, &bytes, cbor_result_bytes_cb);
}

// Owner signatures by the request's signers on reply->id, after the request has been approved.  Two
// signatures from each: BIP340 with anti-exfil, and the hash-based one,
// whose randomizer mixes the device's part (sent with the commitment) with
// the host's entropy, so neither side can steer it and the rest of it is
// fully determined.  The hash signature is too large for one reply and goes
// out in parts, each asked for in order (over QR, with one signer, it is in the reply itself).  With more than
// one signer the signatures are made one at a time as they are asked for, so only one is ever in memory.  Before the first
// reply each of them has been made once and checked, so if one comes out wrong there, no curve signature has gone out either.
static void owner_signature(jade_process_t* process, const uint32_t wallet, const char* context,
    const size_t context_len, const signing_t* sg, commit_reply_t* reply)
{
    // The exchange belongs to the source that sent the request
    const jade_msg_source_t source = process->ctx.source;
    signing_bar_t bar = { .runs = 2 * sg->count };
    uint8_t host_entropy[AUTH_SLOTS_MAX][AUTH_ENTROPY_LEN];
    SENSITIVE_PUSH(host_entropy, sizeof(host_entropy));
    // Over QR the whole hash signature is in one reply, so it is one animated code rather than a round trip for each part
#ifdef CONFIG_HAS_CAMERA
    const bool whole = source == SOURCE_QR && !sg->multi;
#else
    const bool whole = false;
#endif
    // Before anything goes out, so that the exchange cannot stop halfway for want of memory
    signing_room_t* const mem
        = signing_room(512 + (size_t)sg->count * 128 + (size_t)(reply->has_key_set ? reply->n : 0) * 100, whole);
    if (!mem) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Not enough memory to sign");
        goto cleanup;
    }
    reply->count = sg->count;
    reply->multi = sg->multi;
    for (size_t i = 0; i < sg->count; ++i) {
        const uint8_t slot = sg->slots[i];
        auth_hs_key_t hkey;
        SENSITIVE_PUSH(&hkey, sizeof(hkey));
        const bool ok = authority_owner_pubkey(slot, sg->old[i], wallet, context, context_len, reply->pubkey[i])
            && authority_owner_hashkey(slot, sg->old[i], wallet, context, context_len, &hkey)
            && authority_signer_commit(slot, sg->old[i], wallet, context, context_len, reply->id, sg->host_commitment[i],
                reply->signer_commitment[i]);
        if (ok) {
            auth_hs_device_part(&hkey, reply->id, sizeof(reply->id), sg->host_commitment[i], reply->hash_rdev[i]);
            auth_hs_public(&hkey, reply->hash_pubkey[i]);
        }
        SENSITIVE_POP(&hkey);
        if (!ok) {
            jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to commit");
            goto cleanup;
        }
    }
    jade_process_reply_to_message_result(&process->ctx, mem->buf, mem->buf_len, reply, authority_commit_reply);

    // Second message: the host reveals its entropy
    jade_process_load_in_message_from(process, source);
    if (!IS_CURRENT_MESSAGE(process, "authority_signature")) {
        jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Expecting 'authority_signature'");
        goto cleanup;
    }
    GET_MSG_PARAMS(process);
    if (!sg->multi) {
        if (!rpc_get_n_bytes("ae_host_entropy", &params, AUTH_ENTROPY_LEN, host_entropy[0])) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_entropy");
            goto cleanup;
        }
    } else {
        CborValue arr, item;
        size_t len = 0;
        bool ok = rpc_get_array("ae_host_entropies", &params, &arr, &len) && len == sg->count
            && cbor_value_enter_container(&arr, &item) == CborNoError;
        for (size_t i = 0; ok && i < len; ++i) {
            size_t n = AUTH_ENTROPY_LEN;
            ok = cbor_value_is_byte_string(&item) && cbor_value_get_string_length(&item, &n) == CborNoError
                && n == AUTH_ENTROPY_LEN
                && cbor_value_copy_byte_string(&item, host_entropy[i], &n, &item) == CborNoError
                && n == AUTH_ENTROPY_LEN;
        }
        if (!ok) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_entropies");
            goto cleanup;
        }
    }
    signature_reply_t* const sreply = &mem->reply;
    sreply->count = sg->count;
    sreply->multi = sg->multi;
    for (size_t i = 0; i < sg->count; ++i) {
        if (!authority_sign(sg->slots[i], sg->old[i], wallet, context, context_len, reply->id, sg->host_commitment[i],
                host_entropy[i], sreply->signature[i])) {
            // Almost always a host error (entropy not matching its commitment);
            // the device's own checks on the signature also end here
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS,
                "Entropy does not match commitment, or signature check failed");
            goto cleanup;
        }
    }
    gui_set_current_activity(make_progress_bar_activity("Signing", "Making it twice", &bar.bar));
    for (size_t i = 0; i < sg->count; ++i) {
        if (!hash_sign_one(sg, wallet, context, context_len, reply, host_entropy[i], i, &mem->hsig, false, sreply->digest[i], &bar)) {
            jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, HASH_SIG_WRONG);
            goto cleanup;
        }
    }
    if (sg->count == 1) {
        if (!hash_sign_one(sg, wallet, context, context_len, reply, host_entropy[0], 0, &mem->hsig, true, sreply->digest[0], &bar)) {
            jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, HASH_SIG_WRONG);
            goto cleanup;
        }
        if (whole) {
            auth_hs_read(&mem->hsig, 0, AUTH_HS_SIG_LEN, mem->whole);
            sreply->hash_signature = mem->whole;
        }
    }
    jade_process_reply_to_message_result(&process->ctx, mem->buf, mem->buf_len, sreply, authority_signature_reply);
    if (whole) {
        JADE_LOGI("Success");
        goto cleanup;
    }

    for (size_t signer = 0; signer < sg->count; ++signer) {
        for (size_t part = 0; part < HASH_SIG_PARTS; ++part) {
            if (!hash_part_asked(process, source, part, signer, sg->multi)) {
                goto cleanup;
            }
            if (part == 0 && sg->count > 1
                && !hash_sign_one(sg, wallet, context, context_len, reply, host_entropy[signer], signer, &mem->hsig, true,
                    sreply->digest[signer], &bar)) {
                jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, HASH_SIG_WRONG);
                goto cleanup;
            }
            hash_part_reply(process, mem, part);
        }
    }
    JADE_LOGI("Success");

cleanup:
    signing_room_free(mem);
    SENSITIVE_POP(host_entropy);
}

void authority_sign_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    char* message = NULL;
    commit_reply_t* reply = NULL;

    ASSERT_CURRENT_MESSAGE(process, "authority_sign");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet;
    char context[AUTH_CONTEXT_MAX_LEN + 1];
    size_t context_len;
    if (!get_indexes(process, &params, &wallet, NULL) || !get_context(process, &params, context, &context_len)) {
        goto cleanup;
    }
    // Own copy: everything shown and signed comes from it
    message = JADE_MALLOC(AUTH_MESSAGE_MAX_LEN + 1);
    size_t message_len = 0;
    if (!get_text(&params, "message", message, AUTH_MESSAGE_MAX_LEN, &message_len)
        || !auth_message_valid(message, message_len)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid message");
        goto cleanup;
    }
    if (auth_message_is_statement(message, message_len)) {
        // The device composes these itself, from its own keys (authority_signup, _contact, _swap, _move)
        jade_process_reject_message(
            process, CBOR_RPC_BAD_PARAMETERS, "Message is a protocol statement: use its own request");
        goto cleanup;
    }
    signing_t sg;
    if (!get_signing(process, &params, &sg)) {
        goto cleanup;
    }

    reply = JADE_CALLOC(1, sizeof(*reply));
    authority_message_hash(context, context_len, message, message_len, reply->id);
    auth_request_t req = { .kind = AUTH_REQ_SIGN,
        .wallet = wallet,
        .context = context,
        .context_len = context_len,
        .message = message,
        .message_len = message_len,
        .hash = reply->id };
    request_signers(&req, &sg);
    if (!approve(process, &req)) {
        goto cleanup;
    }
    owner_signature(process, wallet, context, context_len, &sg, reply);

cleanup:
    free(message);
    free(reply);
    return;
}

void authority_replace_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    commit_reply_t* reply = NULL;

    ASSERT_CURRENT_MESSAGE(process, "authority_replace");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet, generation;
    char context[AUTH_CONTEXT_MAX_LEN + 1];
    size_t context_len;
    if (!get_indexes(process, &params, &wallet, &generation)
        || !get_context(process, &params, context, &context_len)) {
        goto cleanup;
    }
    signing_t sg;
    if (!get_signing(process, &params, &sg)) {
        goto cleanup;
    }

    // The device derives the new everyday key itself: the host cannot name a key of its choosing
    reply = JADE_CALLOC(1, sizeof(*reply));
    reply->has_everyday = true;
    if (!authority_everyday_key(wallet, generation, context, context_len, reply->everyday)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    authority_replace_hash(context, context_len, generation, reply->everyday, reply->id);
    auth_request_t req = { .kind = AUTH_REQ_REPLACE,
        .wallet = wallet,
        .generation = generation,
        .context = context,
        .context_len = context_len,
        .hash = reply->id };
    request_signers(&req, &sg);
    if (!approve(process, &req)) {
        goto cleanup;
    }
    owner_signature(process, wallet, context, context_len, &sg, reply);

cleanup:
    free(reply);
    return;
}

// The keys an account made or moved here gets: every seed's owner key pair, the key set they and the threshold make,
// and the everyday key
static bool derive_account_keys(const uint32_t wallet, const uint32_t generation, const char* context,
    const size_t context_len, commit_reply_t* reply)
{
    reply->n = keychain_slot_count();
    reply->threshold = keychain_threshold();
    if (!authority_everyday_key(wallet, generation, context, context_len, reply->everyday)) {
        return false;
    }
    for (uint8_t slot = 1; slot <= reply->n; ++slot) {
        if (!authority_owner_slot_keys(slot, false, wallet, context, context_len, reply->all_pubkey[slot - 1],
                reply->all_hash_pubkey[slot - 1])) {
            return false;
        }
    }
    authority_key_set_hash(reply->threshold, reply->n, reply->all_pubkey, reply->all_hash_pubkey, reply->key_set);
    return true;
}

// An account at a recognizer: the statement names the key set (every seed's owner key pair and the
// threshold), and the everyday key, all the device's own for (wallet, generation, context), so the host cannot
// name keys of its choosing
void authority_signup_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    char* statement = NULL;
    commit_reply_t* reply = NULL;

    ASSERT_CURRENT_MESSAGE(process, "authority_signup");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet, generation;
    char context[AUTH_CONTEXT_MAX_LEN + 1];
    size_t context_len;
    if (!get_indexes(process, &params, &wallet, &generation)
        || !get_context(process, &params, context, &context_len)) {
        goto cleanup;
    }
    uint8_t challenge[AUTH_CHALLENGE_LEN];
    if (!rpc_get_n_bytes("challenge", &params, sizeof(challenge), challenge)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid challenge");
        goto cleanup;
    }
    signing_t sg;
    if (!get_signing(process, &params, &sg)) {
        goto cleanup;
    }
    for (uint8_t i = 0; i < sg.count; ++i) {
        if (sg.old[i]) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "A sign-up uses current seeds only");
            goto cleanup;
        }
    }
    if (sg.n > 1 && !sg.multi) {
        // The host needs every slot's keys for the key set, and they come in the list shape only
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Use ae_host_commitments");
        goto cleanup;
    }

    reply = JADE_CALLOC(1, sizeof(*reply));
    reply->has_everyday = true;
    reply->has_key_set = sg.n > 1;
    display_processing_message_activity();
    statement = JADE_MALLOC(AUTH_MESSAGE_MAX_LEN + 1);
    const size_t statement_len = derive_account_keys(wallet, generation, context, context_len, reply)
        ? auth_signup_statement(statement, AUTH_MESSAGE_MAX_LEN + 1, reply->key_set, reply->everyday, generation,
              challenge)
        : 0;
    if (!statement_len) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    authority_message_hash(context, context_len, statement, statement_len, reply->id);
    auth_request_t req = { .kind = AUTH_REQ_SIGNUP,
        .wallet = wallet,
        .generation = generation,
        .context = context,
        .context_len = context_len,
        .hash = reply->id,
        .challenge = challenge };
    request_signers(&req, &sg);
    if (!approve(process, &req)) {
        goto cleanup;
    }
    owner_signature(process, wallet, context, context_len, &sg, reply);

cleanup:
    free(statement);
    free(reply);
    return;
}

// The contact address: shown as an address and a number; "none" removes it
void authority_contact_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    char* statement = NULL;
    commit_reply_t* reply = NULL;

    ASSERT_CURRENT_MESSAGE(process, "authority_contact");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet, sequence;
    char context[AUTH_CONTEXT_MAX_LEN + 1];
    size_t context_len;
    if (!get_indexes(process, &params, &wallet, NULL) || !get_context(process, &params, context, &context_len)
        || !get_counter(process, &params, "sequence", &sequence)) {
        goto cleanup;
    }
    char address[AUTH_ADDRESS_MAX_LEN + 1];
    size_t address_len = 0;
    if (!get_text(&params, "address", address, AUTH_ADDRESS_MAX_LEN, &address_len)
        || !auth_address_valid(address, address_len)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid address");
        goto cleanup;
    }
    const bool remove = address_len == 4 && !memcmp(address, "none", 4);
    signing_t sg;
    if (!get_signing(process, &params, &sg)) {
        goto cleanup;
    }

    reply = JADE_CALLOC(1, sizeof(*reply));
    statement = JADE_MALLOC(AUTH_MESSAGE_MAX_LEN + 1);
    const size_t statement_len = auth_contact_statement(
        statement, AUTH_MESSAGE_MAX_LEN + 1, remove ? NULL : address, address_len, sequence);
    if (!statement_len) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid contact");
        goto cleanup;
    }
    authority_message_hash(context, context_len, statement, statement_len, reply->id);
    auth_request_t req = { .kind = AUTH_REQ_CONTACT,
        .wallet = wallet,
        .context = context,
        .context_len = context_len,
        .hash = reply->id,
        .sequence = sequence,
        .address = remove ? NULL : address,
        .address_len = remove ? 0 : address_len };
    request_signers(&req, &sg);
    if (!approve(process, &req)) {
        goto cleanup;
    }
    owner_signature(process, wallet, context, context_len, &sg, reply);

cleanup:
    free(statement);
    free(reply);
    return;
}

// Whether the site may let in anybody without these keys.  Off means that nobody can give the account back, and the
// question says so
void authority_ways_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    char* statement = NULL;
    commit_reply_t* reply = NULL;

    ASSERT_CURRENT_MESSAGE(process, "authority_ways");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet, sequence;
    char context[AUTH_CONTEXT_MAX_LEN + 1];
    size_t context_len;
    if (!get_indexes(process, &params, &wallet, NULL) || !get_context(process, &params, context, &context_len)
        || !get_counter(process, &params, "sequence", &sequence)) {
        goto cleanup;
    }
    bool none = false;
    if (!rpc_get_bool("none", &params, &none)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid none");
        goto cleanup;
    }
    signing_t sg;
    if (!get_signing(process, &params, &sg)) {
        goto cleanup;
    }

    reply = JADE_CALLOC(1, sizeof(*reply));
    statement = JADE_MALLOC(AUTH_MESSAGE_MAX_LEN + 1);
    const size_t statement_len = auth_ways_statement(statement, AUTH_MESSAGE_MAX_LEN + 1, none, sequence);
    JADE_ASSERT(statement_len);
    authority_message_hash(context, context_len, statement, statement_len, reply->id);
    auth_request_t req = { .kind = AUTH_REQ_WAYS,
        .wallet = wallet,
        .context = context,
        .context_len = context_len,
        .hash = reply->id,
        .sequence = sequence,
        .ways_none = none };
    request_signers(&req, &sg);
    if (!approve(process, &req)) {
        goto cleanup;
    }
    owner_signature(process, wallet, context, context_len, &sg, reply);

cleanup:
    free(statement);
    free(reply);
    return;
}

// A seed replaced: the statement puts the keys of the seed the device now holds in the slot in place of
// the old ones, signed by m seeds.  The device derives the keys itself, so the host cannot name keys of its
// choosing.
void authority_swap_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    char* statement = NULL;
    commit_reply_t* reply = NULL;

    ASSERT_CURRENT_MESSAGE(process, "authority_swap");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet, sequence;
    uint8_t slot;
    char context[AUTH_CONTEXT_MAX_LEN + 1];
    size_t context_len;
    if (!get_indexes(process, &params, &wallet, NULL) || !get_context(process, &params, context, &context_len)
        || !get_counter(process, &params, "sequence", &sequence)) {
        goto cleanup;
    }
    if (!rpc_has_field_data("slot", &params)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid slot");
        goto cleanup;
    }
    if (!get_slot(process, &params, &slot)) {
        goto cleanup;
    }
    signing_t sg;
    if (!get_signing(process, &params, &sg)) {
        goto cleanup;
    }

    reply = JADE_CALLOC(1, sizeof(*reply));
    reply->has_slot_keys = true;
    statement = JADE_MALLOC(AUTH_MESSAGE_MAX_LEN + 1);
    const size_t statement_len
        = authority_owner_slot_keys(slot, false, wallet, context, context_len, reply->slot_pubkey, reply->slot_hash_pubkey)
        ? auth_swap_statement(
              statement, AUTH_MESSAGE_MAX_LEN + 1, slot, reply->slot_pubkey, reply->slot_hash_pubkey, sequence)
        : 0;
    if (!statement_len) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    authority_message_hash(context, context_len, statement, statement_len, reply->id);
    auth_request_t req = { .kind = AUTH_REQ_SWAP,
        .wallet = wallet,
        .context = context,
        .context_len = context_len,
        .hash = reply->id,
        .sequence = sequence,
        .slot = slot };
    request_signers(&req, &sg);
    if (!approve(process, &req)) {
        goto cleanup;
    }
    owner_signature(process, wallet, context, context_len, &sg, reply);

cleanup:
    free(statement);
    free(reply);
    return;
}

// An account moved to this device's keys: the statement names the key set and the everyday key, all derived here as
// for a sign-up.  The new keys sign it ('slots'), and for an account that has some of these seeds already ('old_slots':
// seeds were added since) so do the old ones, in the same approval.
void authority_move_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    char* statement = NULL;
    commit_reply_t* reply = NULL;

    ASSERT_CURRENT_MESSAGE(process, "authority_move");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint32_t wallet, generation, sequence;
    char context[AUTH_CONTEXT_MAX_LEN + 1];
    size_t context_len;
    if (!get_indexes(process, &params, &wallet, &generation) || !get_context(process, &params, context, &context_len)
        || !get_counter(process, &params, "sequence", &sequence)) {
        goto cleanup;
    }
    // An account must not end up with keys that are gone with the next lock, and while a replaced seed is kept some
    // accounts still wait for their swap: that comes first
    if (keychain_has_temporary()) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Not with a temporary seed");
        goto cleanup;
    }
    if (keychain_has_passphrase_once()) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Not with a passphrase for one unlock");
        goto cleanup;
    }
    if (keychain_has_old()) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Remove the old seed first");
        goto cleanup;
    }
    uint8_t old_key_set[SHA256_LEN];
    if (!rpc_get_n_bytes("old_key_set", &params, sizeof(old_key_set), old_key_set)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid old_key_set");
        goto cleanup;
    }
    signing_t sg = { .n = keychain_slot_count(), .m = keychain_threshold() };
    if (!get_slots(&params, "slots", sg.m, sg.slots, &sg.count) || sg.count != sg.m) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid slots");
        goto cleanup;
    }
    uint8_t old_slots[AUTH_SLOTS_MAX], old_count;
    if (!get_slots(&params, "old_slots", sg.n, old_slots, &old_count)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid old_slots");
        goto cleanup;
    }
    auth_request_t req = { .kind = AUTH_REQ_MOVE,
        .wallet = wallet,
        .generation = generation,
        .context = context,
        .context_len = context_len,
        .sequence = sequence };
    request_signers(&req, &sg); // the pages name the new keys' signers here and the old keys' apart
    for (uint8_t i = 0; i < old_count; ++i) {
        req.old_keys |= (uint16_t)(1u << (old_slots[i] - 1));
        if (!memchr(sg.slots, old_slots[i], sg.count)) {
            sg.slots[sg.count++] = old_slots[i];
        }
    }
    if (!get_commitments(process, &params, &sg)) {
        goto cleanup;
    }

    reply = JADE_CALLOC(1, sizeof(*reply));
    reply->has_everyday = true;
    reply->has_key_set = true;
    display_processing_message_activity();
    statement = JADE_MALLOC(AUTH_MESSAGE_MAX_LEN + 1);
    const size_t statement_len = derive_account_keys(wallet, generation, context, context_len, reply)
        ? auth_move_statement(statement, AUTH_MESSAGE_MAX_LEN + 1, old_key_set, reply->key_set, reply->everyday,
              generation, sequence)
        : 0;
    if (!statement_len) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    authority_message_hash(context, context_len, statement, statement_len, reply->id);
    req.hash = reply->id;
    if (!approve(process, &req)) {
        goto cleanup;
    }
    owner_signature(process, wallet, context, context_len, &sg, reply);

cleanup:
    free(statement);
    free(reply);
    return;
}

// -- one approval for all your contacts (docs/PROTOCOL.md section 15) ---------------------------------------------------------
//
// authority_replace_many {names, wallets, signers?, old?, ae_host_commitments}, or for a move to this device's seeds
//                        {names, wallets, move: true, old_slots?, ae_host_commitments}
//   names    [[name, which], ..], strictly ascending.  'which' adds up 1 for Messages, 2 for Pay and 4 for Drive.  The device puts
//            "chat/", "pay/" or "file/" in front, so none of this can be signed for a site
//   wallets  one for each that a name uses, in that order: {wallet, generation, last?: {name, generation, key, slot, signature}, and
//            for a move sequence}.  'last' is an earlier curve signature by a seed of this device, which shows that the generation
//            isn't far above one that was there
//   A move has one signer for each seed of this device, and then one for each of 'old_slots', whose old seed signs for the keys
//   that the contacts have.
//   -> {next: 0}
//   The rows are the names of the first wallet, then those of the next.  First the new everyday key of each, up to MANY_AT_ONCE
//   at a time, and for a move the computer gives the hash of what each contact has:
// authority_many_keys   {from, lists?: [32 bytes, ..]}      -> {next, keys: [64 bytes, ..]}
//   Then one hash-based signature for each wallet and signer:
// authority_many_tops   {}
//   -> {tops: [[[rdev, hash_owner] per signer] per wallet]}
// authority_signature    {ae_host_entropies}                -> {hash_signatures, hash_signature_parts}
// authority_hash_signature {signer, part}                   -> those bytes.  'signer' counts through the wallets
//   and a curve signature for each row and signer:
// authority_many_rows    {from, ae_host_commitments}        -> {next, signer_commitments}, up to MANY_AT_ONCE, for whole rows
// authority_signature    {ae_host_entropies}                -> {next, signatures}
#define MANY_NAMES 128
#define MANY_NAME_LEN 39
#define MANY_WALLETS 3
#define MANY_AT_ONCE 30
#define MANY_STEP 8 // generations above the last one that need no page of their own, and how many are refused
#define MANY_STEP_MAX 100
#define MANY_HASHES 32 // of rows in one block
#define MANY_RUN 24 // on the bar: one time that a hash-based signature is made, where the key of a row is 1

static const uint32_t MANY_WALLET[MANY_WALLETS] = { 67726584, 806589, 70737669 };

typedef struct {
    uint8_t len, which;
    char s[MANY_NAME_LEN];
} many_name_t;

// What goes back and forth for the rows of one portion
typedef struct {
    uint8_t host[MANY_AT_ONCE][AUTH_COMMITMENT_LEN]; // or the lists that contacts have
    uint8_t entropy[MANY_AT_ONCE][AUTH_ENTROPY_LEN];
    uint8_t out[MANY_AT_ONCE][AUTH_SIG_LEN];
} many_portion_t;

typedef struct {
    // the request
    size_t n_names, n_wallets, n_rows, n_sigs; // rows: a name in a wallet
    many_name_t* name; // blocks of their own, since a board without PSRAM has its memory in pieces
    uint8_t bit[MANY_WALLETS]; // of 'which'
    auth_many_wallet_t wallet[MANY_WALLETS];
    uint32_t sequence[MANY_WALLETS];
    bool move;
    signing_t sg;
    // what is signed
    uint8_t* hashes[(MANY_NAMES * MANY_WALLETS + MANY_HASHES - 1) / MANY_HASHES];
    uint8_t top[MANY_WALLETS][AUTH_HASH_LEN];
    uint8_t rdev[MANY_WALLETS][AUTH_SLOTS_MAX][AUTH_HS_N];
    uint8_t hash_owner[MANY_WALLETS][AUTH_SLOTS_MAX][AUTH_HS_PK_LEN];
    uint8_t digest[MANY_WALLETS][AUTH_SLOTS_MAX][SHA256_LEN];
    uint8_t chain_code[AUTH_SLOTS_MAX][AUTH_CHAIN_CODE_LEN]; // move: of the wallet at hand
    char statement[AUTH_MESSAGE_MAX_LEN + 1];
    many_portion_t* portion;
    size_t out_len; // of each in it: an everyday key, a commitment or a signature
    size_t from, rows;
    enum { MANY_BEGIN, MANY_KEYS, MANY_TOPS, MANY_MADE, MANY_COMMITTED, MANY_SIGNED } what;
    progress_bar_t bar;
    size_t bar_of, bar_at;
} many_t;

void authority_many_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const many_t* const m = ctx;
    CborEncoder map, all, some, pair;
    CborError cberr = cbor_encoder_create_map(container, &map, m->what == MANY_BEGIN || m->what == MANY_TOPS ? 1 : 2);
    JADE_ASSERT(cberr == CborNoError);
    if (m->what == MANY_TOPS) {
        cberr = cbor_encode_text_stringz(&map, "tops");
        JADE_ASSERT(cberr == CborNoError);
        cberr = cbor_encoder_create_array(&map, &all, m->n_wallets);
        JADE_ASSERT(cberr == CborNoError);
        for (size_t w = 0; w < m->n_wallets; ++w) {
            cberr = cbor_encoder_create_array(&all, &some, m->sg.count);
            JADE_ASSERT(cberr == CborNoError);
            for (size_t i = 0; i < m->sg.count; ++i) {
                cberr = cbor_encoder_create_array(&some, &pair, 2);
                JADE_ASSERT(cberr == CborNoError);
                cberr = cbor_encode_byte_string(&pair, m->rdev[w][i], AUTH_HS_N);
                JADE_ASSERT(cberr == CborNoError);
                cberr = cbor_encode_byte_string(&pair, m->hash_owner[w][i], AUTH_HS_PK_LEN);
                JADE_ASSERT(cberr == CborNoError);
                cberr = cbor_encoder_close_container(&some, &pair);
                JADE_ASSERT(cberr == CborNoError);
            }
            cberr = cbor_encoder_close_container(&all, &some);
            JADE_ASSERT(cberr == CborNoError);
        }
        cberr = cbor_encoder_close_container(&map, &all);
        JADE_ASSERT(cberr == CborNoError);
    } else if (m->what == MANY_MADE) {
        add_uint_to_map(&map, "hash_signatures", m->n_sigs);
        add_uint_to_map(&map, "hash_signature_parts", HASH_SIG_PARTS);
    } else {
        const size_t count = m->rows * (m->what == MANY_KEYS ? 1 : m->sg.count);
        add_uint_to_map(&map, "next", m->from + (m->what == MANY_COMMITTED ? 0 : m->rows));
        if (m->what != MANY_BEGIN) {
            cberr = cbor_encode_text_stringz(
                &map, m->what == MANY_KEYS ? "keys" : m->what == MANY_SIGNED ? "signatures" : "signer_commitments");
            JADE_ASSERT(cberr == CborNoError);
            cberr = cbor_encoder_create_array(&map, &all, count);
            JADE_ASSERT(cberr == CborNoError);
            for (size_t i = 0; i < count; ++i) {
                cberr = cbor_encode_byte_string(&all, m->portion->out[i], m->out_len);
                JADE_ASSERT(cberr == CborNoError);
            }
            cberr = cbor_encoder_close_container(&map, &all);
            JADE_ASSERT(cberr == CborNoError);
        }
    }
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

// The name in a wallet as it is signed
static bool many_context(const many_t* m, const size_t w, const char* name, const size_t len, char out[AUTH_CONTEXT_MAX_LEN + 1],
    size_t* out_len)
{
    const char* const front = authority_contact_names(m->wallet[w].wallet);
    const int ret = snprintf(out, AUTH_CONTEXT_MAX_LEN + 1, "%s%.*s", front, (int)len, name);
    *out_len = ret > 0 ? (size_t)ret : 0;
    return len && ret > 0 && ret <= AUTH_CONTEXT_MAX_LEN && auth_context_valid(out, *out_len);
}

// The wallet and the name of a row
static size_t many_row(const many_t* m, size_t row, char context[AUTH_CONTEXT_MAX_LEN + 1], size_t* context_len)
{
    for (size_t w = 0; w < m->n_wallets; ++w) {
        for (size_t i = 0; i < m->n_names; ++i) {
            if ((m->name[i].which & m->bit[w]) && !row--) {
                JADE_ASSERT(many_context(m, w, m->name[i].s, m->name[i].len, context, context_len));
                return w;
            }
        }
    }
    JADE_ASSERT(false);
    return 0;
}

static uint8_t* many_hash(many_t* m, const size_t row) { return m->hashes[row / MANY_HASHES] + (row % MANY_HASHES) * AUTH_HASH_LEN; }

static bool get_many_names(const CborValue* params, many_t* m)
{
    CborValue arr, item, pair;
    size_t len = 0, two = 0;
    if (!rpc_get_array("names", params, &arr, &len) || !len || len > MANY_NAMES
        || cbor_value_enter_container(&arr, &item) != CborNoError) {
        return false;
    }
    for (; m->n_names < len; ++m->n_names) {
        many_name_t* const n = &m->name[m->n_names];
        char s[MANY_NAME_LEN + 1];
        size_t size = 0, written = sizeof(s);
        uint64_t which = 0;
        if (!cbor_value_is_array(&item) || cbor_value_get_array_length(&item, &two) != CborNoError || two != 2
            || cbor_value_enter_container(&item, &pair) != CborNoError || !cbor_value_is_text_string(&pair)
            || cbor_value_calculate_string_length(&pair, &size) != CborNoError || !size || size > MANY_NAME_LEN
            || cbor_value_copy_text_string(&pair, s, &written, &pair) != CborNoError || written != size || memchr(s, '\0', size)
            || !cbor_value_is_unsigned_integer(&pair) || cbor_value_get_uint64(&pair, &which) != CborNoError || !which
            || which >= 1u << MANY_WALLETS || cbor_value_advance(&pair) != CborNoError
            || cbor_value_leave_container(&item, &pair) != CborNoError) {
            return false;
        }
        memcpy(n->s, s, size);
        n->len = (uint8_t)size;
        n->which = (uint8_t)which;
        if (m->n_names) { // in order, so none is there twice
            const many_name_t* const p = n - 1;
            const int cmp = memcmp(p->s, n->s, p->len < n->len ? p->len : n->len);
            if (cmp > 0 || (!cmp && p->len >= n->len)) {
                return false;
            }
        }
    }
    return true;
}

// An earlier signature by one of this device's seeds, on a replacement or on nothing else
static bool many_last(const CborValue* entry, const many_t* m, const size_t w, uint32_t* generation)
{
    CborValue last;
    char name[MANY_NAME_LEN + 1], context[AUTH_CONTEXT_MAX_LEN + 1];
    size_t name_len = 0, context_len = 0;
    uint32_t slot = 0;
    uint8_t everyday[AUTH_EVERYDAY_LEN], sig[AUTH_SIG_LEN], hash[AUTH_HASH_LEN], pubkey[AUTH_PUBKEY_LEN];
    secp256k1_xonly_pubkey key;
    if (!rpc_get_map("last", entry, &last) || !get_text(&last, "name", name, MANY_NAME_LEN, &name_len)
        || !many_context(m, w, name, name_len, context, &context_len) || !rpc_get_uint32("generation", &last, generation)
        || *generation > AUTH_GENERATION_MAX || !rpc_get_uint32("slot", &last, &slot) || slot < 1 || slot > m->sg.n
        || !rpc_get_n_bytes("key", &last, sizeof(everyday), everyday) || !rpc_get_n_bytes("signature", &last, sizeof(sig), sig)) {
        return false;
    }
    authority_replace_hash(context, context_len, *generation, everyday, hash);
    const secp256k1_context* const ctx = wally_get_secp_context();
    return authority_owner_pubkey((uint8_t)slot, false, m->wallet[w].wallet, context, context_len, pubkey)
        && secp256k1_xonly_pubkey_parse(ctx, &key, pubkey) && secp256k1_schnorrsig_verify(ctx, sig, hash, sizeof(hash), &key);
}

// NULL, or what is wrong
static const char* get_many_wallets(const CborValue* params, many_t* m)
{
    uint8_t used = 0;
    for (size_t i = 0; i < m->n_names; ++i) {
        used |= m->name[i].which;
    }
    CborValue arr, item;
    size_t len = 0;
    if (!rpc_get_array("wallets", params, &arr, &len) || len > MANY_WALLETS || cbor_value_enter_container(&arr, &item) != CborNoError) {
        return "Invalid wallets";
    }
    for (size_t b = 0; b < MANY_WALLETS; ++b) {
        if (!(used >> b & 1)) {
            continue;
        }
        const size_t w = m->n_wallets++;
        auth_many_wallet_t* const mw = &m->wallet[w];
        m->bit[w] = (uint8_t)(1u << b);
        if (w >= len || !cbor_value_is_map(&item) || !rpc_get_uint32("wallet", &item, &mw->wallet) || mw->wallet != MANY_WALLET[b]) {
            return "Invalid wallets";
        }
        if (!rpc_get_uint32("generation", &item, &mw->generation) || !mw->generation || mw->generation > AUTH_GENERATION_MAX) {
            return "Invalid generation";
        }
        if (rpc_has_field_data("last", &item) && !many_last(&item, m, w, &mw->last)) {
            return "Invalid last";
        }
        if (mw->generation <= mw->last) {
            return "The generation has to be higher";
        }
        if (mw->generation - mw->last > MANY_STEP_MAX) {
            return "The generation is too far above the last one";
        }
        mw->unseen = mw->generation - mw->last > MANY_STEP;
        if (m->move != rpc_has_field_data("sequence", &item)
            || (m->move
                && (!rpc_get_uint32("sequence", &item, &m->sequence[w]) || !m->sequence[w] || m->sequence[w] > AUTH_SEQUENCE_MAX))) {
            return "Invalid sequence";
        }
        mw->sequence = m->sequence[w];
        for (size_t i = 0; i < m->n_names; ++i) {
            char context[AUTH_CONTEXT_MAX_LEN + 1];
            size_t context_len;
            if ((m->name[i].which & m->bit[w]) && !many_context(m, w, m->name[i].s, m->name[i].len, context, &context_len)) {
                return "Invalid names";
            }
            m->n_rows += (m->name[i].which & m->bit[w]) != 0;
        }
        if (cbor_value_advance(&item) != CborNoError) {
            return "Invalid wallets";
        }
    }
    return m->n_wallets == len ? NULL : "Invalid wallets";
}

static void many_name_at(const void* ctx, const size_t i, char* out, const size_t out_len)
{
    const many_t* const m = ctx;
    snprintf(out, out_len, "%.*s", (int)m->name[i].len, m->name[i].s);
}

// 'count' byte strings of 32 bytes
static bool get_hashes(const CborValue* params, const char* field, const size_t count, uint8_t (*out)[SHA256_LEN])
{
    CborValue arr, item;
    size_t len = 0;
    bool ok = rpc_get_array(field, params, &arr, &len) && len == count && cbor_value_enter_container(&arr, &item) == CborNoError;
    for (size_t i = 0; ok && i < len; ++i) {
        size_t n = SHA256_LEN;
        ok = cbor_value_is_byte_string(&item) && cbor_value_get_string_length(&item, &n) == CborNoError && n == SHA256_LEN
            && cbor_value_copy_byte_string(&item, out[i], &n, &item) == CborNoError && n == SHA256_LEN;
    }
    return ok;
}

static bool many_opens(const uint8_t entropy[AUTH_ENTROPY_LEN], const uint8_t commitment[AUTH_COMMITMENT_LEN])
{
    uint8_t check[AUTH_COMMITMENT_LEN];
    JADE_WALLY_VERIFY(wally_bip340_tagged_hash(entropy, AUTH_ENTROPY_LEN, AUTH_TAG_S2C_DATA, check, sizeof(check)));
    return !memcmp(check, commitment, sizeof(check));
}

static void many_step(void* ctx, const unsigned done, const unsigned of)
{
    many_t* const m = ctx;
    update_progress_bar(&m->bar, m->bar_of, m->bar_at + MANY_RUN * done / of);
}

// What the contact has of these seeds from now on: a hash of the curve owner key and the hidden hash-based one of each
static bool many_list(many_t* m, const size_t w, const char* context, const size_t context_len, uint8_t out[AUTH_HASH_LEN])
{
    uint8_t list[2 + AUTH_SLOTS_MAX * (AUTH_PUBKEY_LEN + AUTH_HASH_LEN)];
    list[0] = m->sg.m;
    list[1] = m->sg.n;
    uint8_t* p = list + 2;
    for (uint8_t slot = 1; slot <= m->sg.n; ++slot) {
        if (!authority_owner_pubkey(slot, false, m->wallet[w].wallet, context, context_len, p)) {
            return false;
        }
        authority_owner_hash(m->chain_code[slot - 1], context, context_len, m->hash_owner[w][slot - 1], p + AUTH_PUBKEY_LEN);
        p += AUTH_PUBKEY_LEN + AUTH_HASH_LEN;
    }
    JADE_WALLY_VERIFY(wally_bip340_tagged_hash(list, (size_t)(p - list), AUTH_TAG_OWNER_LIST, out, AUTH_HASH_LEN));
    return true;
}

// The new everyday key of each row in this portion, and the hash that is signed for it
static bool many_changes(many_t* m)
{
    size_t at = SIZE_MAX;
    for (size_t i = 0; i < m->rows; ++i) {
        char context[AUTH_CONTEXT_MAX_LEN + 1];
        size_t context_len;
        const size_t w = many_row(m, m->from + i, context, &context_len);
        const auth_many_wallet_t* const mw = &m->wallet[w];
        uint8_t* const everyday = m->portion->out[i];
        uint8_t* const hash = many_hash(m, m->from + i);
        for (uint8_t s = 0; m->move && at != w && s < m->sg.n; ++s) {
            uint8_t ec[AUTH_EC_PUBKEY_LEN];
            if (!authority_watchonly(s + 1, mw->wallet, m->chain_code[s], ec)) {
                return false;
            }
        }
        at = w;
        if (!authority_everyday_key(mw->wallet, mw->generation, context, context_len, everyday)) {
            return false;
        }
        if (m->move) {
            uint8_t list[AUTH_HASH_LEN];
            if (!many_list(m, w, context, context_len, list)) {
                return false;
            }
            const size_t len = auth_move_statement(m->statement, sizeof(m->statement), m->portion->host[i], list, everyday,
                mw->generation, m->sequence[w]);
            JADE_ASSERT(len);
            authority_message_hash(context, context_len, m->statement, len, hash);
        } else {
            authority_replace_hash(context, context_len, mw->generation, everyday, hash);
        }
        update_progress_bar(&m->bar, m->bar_of, ++m->bar_at);
    }
    return true;
}

// The top of a wallet's tree.  Two and two together, and one that is left over goes up as it is
static void many_top(many_t* m, const size_t w)
{
    uint8_t stack[9][AUTH_HASH_LEN], height[9];
    size_t n = 0, row = 0;
    for (size_t b = 0; b < w; ++b) {
        for (size_t i = 0; i < m->n_names; ++i) {
            row += (m->name[i].which & m->bit[b]) != 0;
        }
    }
    for (size_t i = 0; i < m->n_names; ++i) {
        if (m->name[i].which & m->bit[w]) {
            authority_rows_leaf(many_hash(m, row++), stack[n]);
            height[n++] = 0;
            while (n > 1 && height[n - 1] == height[n - 2]) {
                authority_rows_node(stack[n - 2], stack[n - 1], stack[n - 2]);
                ++height[--n - 1];
            }
        }
    }
    while (n > 1) {
        authority_rows_node(stack[n - 2], stack[n - 1], stack[n - 2]);
        --n;
    }
    authority_rows_signed(m->wallet[w].wallet, stack[0], m->top[w]);
}

static bool many_sign_top(many_t* m, const size_t w, const size_t i, const uint8_t entropy[AUTH_ENTROPY_LEN],
    const auth_hs_sig_t* hsig, const bool again)
{
    auth_hs_key_t hkey;
    SENSITIVE_PUSH(&hkey, sizeof(hkey));
    uint8_t r[AUTH_HS_N];
    bool ok = authority_contact_hashkey(m->sg.slots[i], m->sg.old[i], m->wallet[w].wallet, &hkey);
    if (ok) {
        auth_hs_randomizer(m->rdev[w][i], entropy, r);
        const auth_hs_progress_t progress = { .step = many_step, .ctx = m };
        ok = again ? auth_hs_sign_again(&hkey, m->top[w], AUTH_HASH_LEN, r, hsig, m->digest[w][i], &progress)
                   : auth_hs_sign_first(
                         &hkey, m->hash_owner[w][i], m->top[w], AUTH_HASH_LEN, r, hsig, m->digest[w][i], &progress);
        m->bar_at += MANY_RUN;
    }
    SENSITIVE_POP(&hkey);
    return ok;
}

static void many_free(many_t* m)
{
    if (m) {
        for (size_t i = 0; i < sizeof(m->hashes) / sizeof(m->hashes[0]); ++i) {
            free(m->hashes[i]);
        }
        free(m->name);
        free(m->portion);
        free(m);
    }
}

// Who signs.  NULL, or what is wrong
static const char* get_many_signers(jade_process_t* process, const CborValue* params, many_t* m, bool* said)
{
    signing_t* const sg = &m->sg;
    if (!m->move) {
        *said = !get_signing(process, params, sg);
        return *said ? "" : sg->multi ? NULL : "Invalid ae_host_commitments";
    }
    if (rpc_has_field_data("signers", params) || rpc_has_field_data("old", params)) {
        return "Invalid signers"; // every new key signs, or somebody could name one that nobody has
    }
    // as for a move at a site
    if (keychain_has_temporary()) {
        return "Not with a temporary seed";
    }
    if (keychain_has_passphrase_once()) {
        return "Not with a passphrase for one unlock";
    }
    memset(sg, 0, sizeof(*sg));
    sg->n = sg->count = keychain_slot_count();
    sg->m = keychain_threshold();
    for (uint8_t i = 0; i < sg->n; ++i) {
        sg->slots[i] = i + 1;
    }
    if (rpc_has_field_data("old_slots", params)) {
        uint8_t old[AUTH_SLOTS_MAX], count;
        if (!get_slots(params, "old_slots", AUTH_SLOTS_MAX - sg->n, old, &count)) {
            return "Invalid old_slots";
        }
        for (uint8_t i = 0; i < count; ++i) {
            if (!keychain_slot_has_old(old[i])) {
                return "Invalid old_slots";
            }
            sg->old[sg->count] = true;
            sg->slots[sg->count++] = old[i];
        }
    }
    *said = !get_commitments(process, params, sg);
    return *said ? "" : NULL;
}

void authority_replace_many_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "authority_replace_many");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    // The exchange belongs to the source that sent the request
    const jade_msg_source_t source = process->ctx.source;
    signing_room_t* mem = NULL;
    uint8_t(*entropy)[AUTH_ENTROPY_LEN] = NULL; // of the hash-based signatures, one for each signer
    many_t* const m = calloc(1, sizeof(many_t));
    if (m) {
        m->name = malloc(MANY_NAMES * sizeof(many_name_t));
        m->portion = malloc(sizeof(many_portion_t));
    }
    GET_MSG_PARAMS(process);
    if (!m || !m->name || !m->portion) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Not enough memory to sign");
        goto cleanup;
    }

    if (rpc_has_field_data("move", &params) && (!rpc_get_bool("move", &params, &m->move) || !m->move)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid move");
        goto cleanup;
    }
    bool said = false; // whether it was refused already
    const char* wrong = get_many_signers(process, &params, m, &said);
    if (!wrong) {
        wrong = get_many_names(&params, m) ? get_many_wallets(&params, m) : "Invalid names";
    }
    if (wrong) {
        if (!said) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, wrong);
        }
        goto cleanup;
    }
    m->n_sigs = m->n_wallets * m->sg.count;
    const auth_many_t shown = { .n_wallets = (uint8_t)m->n_wallets,
        .wallet = m->wallet,
        .names = (uint16_t)m->n_names,
        .move = m->move,
        .name_at = many_name_at,
        .ctx = m };
    auth_request_t req = { .kind = AUTH_REQ_MANY, .many = &shown };
    request_signers(&req, &m->sg);
    req.signer_count = m->move ? m->sg.n : req.signer_count;
    if (!approve(process, &req)) {
        goto cleanup;
    }

    // Before anything goes out, so that the exchange cannot stop halfway for want of memory
    mem = signing_room(MAX_OUTPUT_MSG_SIZE, false);
    entropy = room(AUTH_SLOTS_MAX * AUTH_ENTROPY_LEN, false);
    bool ok = mem && entropy;
    for (size_t i = 0; ok && i * MANY_HASHES < m->n_rows; ++i) {
        m->hashes[i] = room(MANY_HASHES * AUTH_HASH_LEN, false);
        ok = m->hashes[i] != NULL;
    }
    if (!ok) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Not enough memory to sign");
        goto cleanup;
    }

    m->bar_of = m->n_rows + 2 * MANY_RUN * m->n_sigs;
    gui_set_current_activity(make_progress_bar_activity("Signing", "Making it twice", &m->bar));
    for (size_t w = 0; ok && w < m->n_wallets; ++w) {
        for (size_t i = 0; ok && i < m->sg.count; ++i) {
            auth_hs_key_t hkey;
            SENSITIVE_PUSH(&hkey, sizeof(hkey));
            ok = authority_contact_hashkey(m->sg.slots[i], m->sg.old[i], m->wallet[w].wallet, &hkey);
            auth_hs_public(&hkey, m->hash_owner[w][i]);
            SENSITIVE_POP(&hkey);
        }
    }
    if (!ok) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
        goto cleanup;
    }
    m->what = MANY_BEGIN;
    m->out_len = AUTH_EVERYDAY_LEN;
    for (m->from = 0, m->rows = 0;; m->what = MANY_KEYS) {
        jade_process_reply_to_message_result(&process->ctx, mem->buf, mem->buf_len, m, authority_many_reply);
        m->from += m->rows;
        jade_process_load_in_message_from(process, source);
        const bool all = m->from == m->n_rows;
        if (!IS_CURRENT_MESSAGE(process, all ? "authority_many_tops" : "authority_many_keys")) {
            jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR,
                all ? "Expecting 'authority_many_tops'" : "Expecting 'authority_many_keys'");
            goto cleanup;
        }
        if (all) {
            break;
        }
        GET_MSG_PARAMS(process);
        const size_t left = m->n_rows - m->from;
        m->rows = left < MANY_AT_ONCE ? left : MANY_AT_ONCE;
        uint32_t from = 0;
        if (!rpc_get_uint32("from", &params, &from) || from != m->from
            || (m->move ? !get_hashes(&params, "lists", m->rows, m->portion->host) : rpc_has_field_data("lists", &params))) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Rows come in order, and for a move with their lists");
            goto cleanup;
        }
        if (!many_changes(m)) {
            jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive key");
            goto cleanup;
        }
    }
    for (size_t w = 0; ok && w < m->n_wallets; ++w) {
        many_top(m, w);
        for (size_t i = 0; ok && i < m->sg.count; ++i) {
            auth_hs_key_t hkey;
            SENSITIVE_PUSH(&hkey, sizeof(hkey));
            ok = authority_contact_hashkey(m->sg.slots[i], m->sg.old[i], m->wallet[w].wallet, &hkey);
            auth_hs_device_part(&hkey, m->top[w], AUTH_HASH_LEN, m->sg.host_commitment[i], m->rdev[w][i]);
            SENSITIVE_POP(&hkey);
        }
    }
    if (!ok) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to commit");
        goto cleanup;
    }
    m->what = MANY_TOPS;
    jade_process_reply_to_message_result(&process->ctx, mem->buf, mem->buf_len, m, authority_many_reply);

    jade_process_load_in_message_from(process, source);
    if (!IS_CURRENT_MESSAGE(process, "authority_signature")) {
        jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Expecting 'authority_signature'");
        goto cleanup;
    }
    {
        GET_MSG_PARAMS(process);
        ok = get_hashes(&params, "ae_host_entropies", m->sg.count, entropy);
        for (size_t i = 0; ok && i < m->sg.count; ++i) {
            ok = many_opens(entropy[i], m->sg.host_commitment[i]);
        }
        if (!ok) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_entropies");
            goto cleanup;
        }
    }
    // Each is made once and checked before any goes out, and made again before its own first byte
    for (size_t n = 0; ok && n < m->n_sigs; ++n) {
        ok = many_sign_top(m, n / m->sg.count, n % m->sg.count, entropy[n % m->sg.count], &mem->hsig, false);
    }
    if (!ok) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, HASH_SIG_WRONG);
        goto cleanup;
    }
    m->what = MANY_MADE;
    jade_process_reply_to_message_result(&process->ctx, mem->buf, mem->buf_len, m, authority_many_reply);
    for (size_t n = 0; n < m->n_sigs; ++n) {
        for (size_t part = 0; part < HASH_SIG_PARTS; ++part) {
            if (!hash_part_asked(process, source, part, n, true)) {
                goto cleanup;
            }
            if (!part && !many_sign_top(m, n / m->sg.count, n % m->sg.count, entropy[n % m->sg.count], &mem->hsig, true)) {
                jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, HASH_SIG_WRONG);
                goto cleanup;
            }
            hash_part_reply(process, mem, part);
        }
    }

    // From here on every row whose curve signatures have arrived is whole
    for (m->from = 0; m->from < m->n_rows; m->from += m->rows) {
        many_portion_t* const p = m->portion;
        jade_process_load_in_message_from(process, source);
        if (!IS_CURRENT_MESSAGE(process, "authority_many_rows")) {
            jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Expecting 'authority_many_rows'");
            goto cleanup;
        }
        {
            GET_MSG_PARAMS(process);
            const size_t left = m->n_rows - m->from, most = MANY_AT_ONCE / m->sg.count;
            m->rows = left < most ? left : most;
            uint32_t from = 0;
            if (!rpc_get_uint32("from", &params, &from) || from != m->from
                || !get_hashes(&params, "ae_host_commitments", m->rows * m->sg.count, p->host)) {
                jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Rows are signed in order");
                goto cleanup;
            }
        }
        for (int step = 0; step < 2; ++step) {
            for (size_t i = 0; ok && i < m->rows * m->sg.count; ++i) {
                const size_t s = i % m->sg.count;
                char context[AUTH_CONTEXT_MAX_LEN + 1];
                size_t context_len;
                const size_t row = m->from + i / m->sg.count;
                const uint32_t wallet = m->wallet[many_row(m, row, context, &context_len)].wallet;
                const uint8_t* const hash = many_hash(m, row);
                ok = step ? authority_sign(m->sg.slots[s], m->sg.old[s], wallet, context, context_len, hash, p->host[i],
                         p->entropy[i], p->out[i])
                          : authority_signer_commit(m->sg.slots[s], m->sg.old[s], wallet, context, context_len, hash, p->host[i],
                              p->out[i]);
            }
            if (!ok) {
                jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS,
                    "Entropy does not match commitment, or signature check failed");
                goto cleanup;
            }
            m->what = step ? MANY_SIGNED : MANY_COMMITTED;
            m->out_len = step ? AUTH_SIG_LEN : AUTH_SIGNER_COMMITMENT_LEN;
            jade_process_reply_to_message_result(&process->ctx, mem->buf, mem->buf_len, m, authority_many_reply);
            if (step) {
                break;
            }
            jade_process_load_in_message_from(process, source);
            if (!IS_CURRENT_MESSAGE(process, "authority_signature")) {
                jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Expecting 'authority_signature'");
                goto cleanup;
            }
            GET_MSG_PARAMS(process);
            if (!get_hashes(&params, "ae_host_entropies", m->rows * m->sg.count, p->entropy)) {
                jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid ae_host_entropies");
                goto cleanup;
            }
        }
    }
    JADE_LOGI("Success");

cleanup:
    signing_room_free(mem);
    free(entropy);
    many_free(m);
}
#endif // AMALGAMATED_BUILD

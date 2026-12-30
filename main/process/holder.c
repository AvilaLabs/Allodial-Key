#ifndef AMALGAMATED_BUILD
#include "../aes.h"
#include "../jade_assert.h"
#include "../jade_wally_verify.h"
#include "../keychain.h"
#include "../process.h"
#include "../random.h"
#include "../sensitive.h"
#include "../storage.h"
#include "../ui.h"
#include "../utils/cbor_rpc.h"

#include <cbor.h>
#include <mbedtls/chachapoly.h>
#include <stdio.h>
#include <sodium/utils.h>
#include <string.h>
#include <wally_crypto.h>

#include "holder.h"
#include "process_utils.h"

#define HOLDER_TAG_TAG "authority/v0/holder/tag"
#define HOLDER_TAG_SALT "authority/v0/holder/salt"
#define HOLDER_TAG_PROOF "authority/v0/holder/proof"
#define HOLDER_TAG_MASK "authority/v0/holder/mask"
#define HOLDER_TAG_ANSWER "authority/v0/holder/answer"

// Stretching rounds for the final key.  The strength is in the secret (256
// random bits), not here: this only slows a PIN search for someone holding
// both the computer's secret and the device.
#define HOLDER_PBKDF2_ROUNDS 2048

// What we send the host: {name: {id, secret}} for "holder_store" (the new secret),
// or {"holder_get": {ids: [id, ...], nonce}}: the holders it may answer for, and what to mask the secret with
typedef struct {
    const char* name;
    const uint8_t* ids; // id(s), packed
    size_t n_ids;
    const uint8_t* secret; // NULL for holder_get
    const uint8_t* nonce; // for holder_get only
} holder_request_t;

_Static_assert(HOLDER_WRAP_LEN == AES_ENCRYPTED_LEN(KEYCHAIN_WALLET_KEY_LEN) + HMAC_SHA256_LEN, "wrapped key length");

static void add_ids_to_map(CborEncoder* map, const uint8_t* ids, const size_t n_ids)
{
    CborEncoder array;
    CborError cberr = cbor_encode_text_stringz(map, "ids");
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_create_array(map, &array, n_ids);
    JADE_ASSERT(cberr == CborNoError);
    for (size_t i = 0; i < n_ids; ++i) {
        cberr = cbor_encode_byte_string(&array, ids + i * HOLDER_ID_LEN, HOLDER_ID_LEN);
        JADE_ASSERT(cberr == CborNoError);
    }
    cberr = cbor_encoder_close_container(map, &array);
    JADE_ASSERT(cberr == CborNoError);
}

void holder_request_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const holder_request_t* const r = (const holder_request_t*)ctx;
    JADE_ASSERT(r->name && r->ids && r->n_ids);
    JADE_ASSERT(!r->secret != !r->nonce);

    CborEncoder root;
    CborError cberr = cbor_encoder_create_map(container, &root, 1);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encode_text_stringz(&root, r->name);
    JADE_ASSERT(cberr == CborNoError);

    CborEncoder inner;
    cberr = cbor_encoder_create_map(&root, &inner, 2);
    JADE_ASSERT(cberr == CborNoError);
    if (r->secret) {
        JADE_ASSERT(r->n_ids == 1);
        add_bytes_to_map(&inner, "id", r->ids, HOLDER_ID_LEN);
        add_bytes_to_map(&inner, "secret", r->secret, HOLDER_SECRET_LEN);
    } else {
        add_ids_to_map(&inner, r->ids, r->n_ids);
        add_bytes_to_map(&inner, "nonce", r->nonce, HOLDER_NONCE_LEN);
    }
    cberr = cbor_encoder_close_container(&root, &inner);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encoder_close_container(container, &root);
    JADE_ASSERT(cberr == CborNoError);
}

// The result of authority_list_holders: {ids: [id, ...]}
typedef struct {
    const uint8_t* ids;
    size_t n_ids;
} holder_ids_t;

void holder_ids_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const holder_ids_t* const r = (const holder_ids_t*)ctx;

    CborEncoder root;
    CborError cberr = cbor_encoder_create_map(container, &root, 1);
    JADE_ASSERT(cberr == CborNoError);
    add_ids_to_map(&root, r->ids, r->n_ids);
    cberr = cbor_encoder_close_container(container, &root);
    JADE_ASSERT(cberr == CborNoError);
}

static void send_request(jade_process_t* process, const holder_request_t request)
{
    uint8_t buf[256]; // sufficient
    SENSITIVE_PUSH(buf, sizeof(buf));
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &request, holder_request_reply);
    SENSITIVE_POP(buf);
}

// -- the stored records: id || tag || wrapped wallet key, up to HOLDERS_MAX of them

typedef struct {
    uint8_t data[HOLDERS_MAX * HOLDER_RECORD_LEN];
    size_t n;
} holder_records_t;

static bool load_records(holder_records_t* r)
{
    size_t len = 0;
    if (!storage_get_holders(r->data, sizeof(r->data), &len)) {
        r->n = 0;
        return false;
    }
    r->n = len / HOLDER_RECORD_LEN;
    return r->n > 0 && r->n <= HOLDERS_MAX;
}

static bool save_records(const holder_records_t* r)
{
    return r->n > 0 && r->n <= HOLDERS_MAX && storage_set_holders(r->data, r->n * HOLDER_RECORD_LEN);
}

static const uint8_t* record_at(const holder_records_t* r, const size_t i) { return r->data + i * HOLDER_RECORD_LEN; }

// Index of the record with this id, or -1
static int find_record(const holder_records_t* r, const uint8_t* id)
{
    for (size_t i = 0; i < r->n; ++i) {
        if (!sodium_memcmp(record_at(r, i), id, HOLDER_ID_LEN)) {
            return (int)i;
        }
    }
    return -1;
}

// The ids in the records, packed
static void get_ids(const holder_records_t* r, uint8_t* ids)
{
    for (size_t i = 0; i < r->n; ++i) {
        memcpy(ids + i * HOLDER_ID_LEN, record_at(r, i), HOLDER_ID_LEN);
    }
}

size_t holder_count(void)
{
    holder_records_t r;
    return load_records(&r) ? r.n : 0;
}

// tag = tagged_hash("authority/v0/holder/tag", secret)
static void holder_tag(const uint8_t* secret, uint8_t* tag)
{
    JADE_WALLY_VERIFY(
        wally_bip340_tagged_hash(secret, HOLDER_SECRET_LEN, HOLDER_TAG_TAG, tag, HOLDER_TAG_LEN));
}

// What both sides of a connection make from the tag, which neither of them ever sends:
//   the proof that the device has it: tagged_hash("authority/v0/holder/proof", tag || id || host nonce || device nonce)
//   the mask over the secret:         tagged_hash("authority/v0/holder/mask",  tag || id || device nonce || host nonce)
//   the key an answer is sealed with: tagged_hash("authority/v0/holder/answer", tag || id || device nonce || host nonce)
static void holder_shared(const char* what, const uint8_t* tag, const uint8_t* id, const uint8_t* first,
    const uint8_t* second, uint8_t* out, const size_t out_len)
{
    JADE_ASSERT(what && tag && id && first && second);
    JADE_ASSERT(out && out_len == SHA256_LEN);

    uint8_t buf[HOLDER_TAG_LEN + HOLDER_ID_LEN + 2 * HOLDER_NONCE_LEN];
    SENSITIVE_PUSH(buf, sizeof(buf));
    uint8_t* p = buf;
    memcpy(p, tag, HOLDER_TAG_LEN);
    p += HOLDER_TAG_LEN;
    memcpy(p, id, HOLDER_ID_LEN);
    p += HOLDER_ID_LEN;
    memcpy(p, first, HOLDER_NONCE_LEN);
    p += HOLDER_NONCE_LEN;
    memcpy(p, second, HOLDER_NONCE_LEN);
    JADE_WALLY_VERIFY(wally_bip340_tagged_hash(buf, sizeof(buf), what, out, out_len));
    SENSITIVE_POP(buf);
}

// aeskey = first 32 bytes of PBKDF2-HMAC-SHA512(pin, tagged_hash("authority/v0/holder/salt", id || secret), 2048)
void holder_derive_aeskey(const uint8_t* pin, const size_t pin_len, const uint8_t* id, const uint8_t* secret,
    uint8_t* aeskey, const size_t aes_len)
{
    JADE_ASSERT(pin && pin_len > 0);
    JADE_ASSERT(aeskey && aes_len == AES_KEY_LEN_256);

    uint8_t idsecret[HOLDER_ID_LEN + HOLDER_SECRET_LEN];
    SENSITIVE_PUSH(idsecret, sizeof(idsecret));
    uint8_t salt[SHA256_LEN];
    SENSITIVE_PUSH(salt, sizeof(salt));
    uint8_t derived[PBKDF2_HMAC_SHA512_LEN];
    SENSITIVE_PUSH(derived, sizeof(derived));

    memcpy(idsecret, id, HOLDER_ID_LEN);
    memcpy(idsecret + HOLDER_ID_LEN, secret, HOLDER_SECRET_LEN);
    JADE_WALLY_VERIFY(wally_bip340_tagged_hash(idsecret, sizeof(idsecret), HOLDER_TAG_SALT, salt, sizeof(salt)));
    JADE_WALLY_VERIFY(wally_pbkdf2_hmac_sha512(
        pin, pin_len, salt, sizeof(salt), 0, HOLDER_PBKDF2_ROUNDS, derived, sizeof(derived)));
    memcpy(aeskey, derived, aes_len);

    SENSITIVE_POP(derived);
    SENSITIVE_POP(salt);
    SENSITIVE_POP(idsecret);
}

bool holder_make_record(
    const uint8_t* id, const uint8_t* secret, const uint8_t* pin, const size_t pin_len, uint8_t* record)
{
    JADE_ASSERT(id && secret && record);
    uint8_t aeskey[AES_KEY_LEN_256];
    SENSITIVE_PUSH(aeskey, sizeof(aeskey));

    memcpy(record, id, HOLDER_ID_LEN);
    holder_tag(secret, record + HOLDER_ID_LEN);
    holder_derive_aeskey(pin, pin_len, id, secret, aeskey, sizeof(aeskey));
    const bool ok = keychain_wrap_wallet_key(
        aeskey, sizeof(aeskey), record + HOLDER_ID_LEN + HOLDER_TAG_LEN, HOLDER_WRAP_LEN);

    SENSITIVE_POP(aeskey);
    return ok;
}

bool holder_save_only(const uint8_t* record)
{
    holder_records_t r = { .n = 1 };
    memcpy(r.data, record, HOLDER_RECORD_LEN);
    return save_records(&r);
}

bool holder_append(const uint8_t* record)
{
    holder_records_t r;
    if (!load_records(&r) || r.n >= HOLDERS_MAX || find_record(&r, record) >= 0) {
        return false;
    }
    memcpy(r.data + r.n * HOLDER_RECORD_LEN, record, HOLDER_RECORD_LEN);
    ++r.n;
    return save_records(&r);
}

// Wait for the host's 'authority_holder' message, from the source that started the exchange: a
// message from another source is refused and the wait goes on.  False (and, unless the host
// cancelled, the message rejected) if anything else arrives from this source.
static bool await_holder_message(jade_process_t* process, CborValue* params)
{
    jade_process_load_in_message_from(process, process->ctx.source);

    if (IS_CURRENT_MESSAGE(process, "cancel")) {
        return false; // silent
    }
    if (!IS_CURRENT_MESSAGE(process, "authority_holder")) {
        jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Expecting 'authority_holder'");
        return false;
    }
    const CborError cberr = cbor_value_map_find_value(&process->ctx.value, CBOR_RPC_TAG_PARAMS, params);
    if (cberr != CborNoError || !cbor_value_is_valid(params) || cbor_value_get_type(params) == CborInvalidType
        || !cbor_value_is_map(params)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Expecting parameters map");
        return false;
    }
    return true;
}

// The id in the message must be the one we sent
static bool id_matches(const CborValue* params, const uint8_t* id)
{
    const uint8_t* got = NULL;
    size_t got_len = 0;
    rpc_get_bytes_ptr("id", params, &got, &got_len);
    return got && got_len == HOLDER_ID_LEN && !sodium_memcmp(got, id, HOLDER_ID_LEN);
}

bool holder_new(jade_process_t* process, uint8_t* id, uint8_t* secret)
{
    JADE_ASSERT(process);
    JADE_ASSERT(id && secret);

    JADE_LOGI("Making new holder");
    get_random(secret, HOLDER_SECRET_LEN);
    get_random(id, HOLDER_ID_LEN);

    // (this was refused before anybody entered anything; it must not happen here either)
    if (jade_process_over_bluetooth(process)) {
        jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Connect the cable for this");
        return false;
    }

    // Hand the secret to the host; nothing is recorded by the caller until it confirms
    // it has stored it (else the wallet could be locked behind a secret nobody has)
    send_request(process, (holder_request_t) { .name = "holder_store", .ids = id, .n_ids = 1, .secret = secret });

    CborValue params;
    if (!await_holder_message(process, &params)) {
        return false;
    }
    if (!id_matches(&params, id) || !rpc_get_bool_or("stored", &params, false)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Holder secret not confirmed stored");
        await_error_2("Computer did not", "confirm the secret");
        return false;
    }
    return true;
}

bool holder_get(jade_process_t* process, const uint8_t* pin, const size_t pin_len, holder_unlock_t* out)
{
    JADE_ASSERT(process);
    JADE_ASSERT(pin && pin_len > 0);
    JADE_ASSERT(out);
    JADE_ASSERT(IS_CURRENT_MESSAGE(process, "auth_user"));

    JADE_LOGI("Fetching holder secret");

    holder_records_t records;
    if (!load_records(&records)) {
        JADE_LOGE("No holder recorded");
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "No holder recorded for this wallet");
        await_error_2("No holder recorded", "- restore from seed");
        return false;
    }
    uint8_t ids[HOLDERS_MAX * HOLDER_ID_LEN];
    get_ids(&records, ids);
    uint8_t nonce[HOLDER_NONCE_LEN];
    get_random(nonce, sizeof(nonce));
    send_request(process, (holder_request_t) { .name = "holder_get", .ids = ids, .n_ids = records.n, .nonce = nonce });

    CborValue params;
    if (!await_holder_message(process, &params)) {
        return false;
    }

    // A wrong or malicious computer must not be able to burn the user's PIN attempts:
    // everything is checked here, and the keychain (which counts attempts) is not
    // touched unless the id is one recorded and the secret is the one recorded for it.
    bool ok = false;
    uint8_t id[HOLDER_ID_LEN];
    uint8_t host_nonce[HOLDER_NONCE_LEN];
    uint8_t check[HOLDER_TAG_LEN];
    uint8_t secret[HOLDER_SECRET_LEN];
    SENSITIVE_PUSH(secret, sizeof(secret));
    uint8_t mask[SHA256_LEN];
    SENSITIVE_PUSH(mask, sizeof(mask));
    const int idx = rpc_get_n_bytes("id", &params, sizeof(id), id) ? find_record(&records, id) : -1;
    if (idx < 0) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Wrong holder id");
        goto cleanup;
    }
    if (!rpc_get_n_bytes("secret", &params, sizeof(secret), secret)
        || !rpc_get_n_bytes("nonce", &params, sizeof(host_nonce), host_nonce)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Holder secret and nonce must be 32 bytes each");
        goto cleanup;
    }

    // It comes masked with what only the holder and this device can make, so that a device in between has no use for it
    _Static_assert(sizeof(mask) == sizeof(secret), "mask length");
    const uint8_t* const tag = record_at(&records, idx) + HOLDER_ID_LEN;
    holder_shared(HOLDER_TAG_MASK, tag, id, nonce, host_nonce, mask, sizeof(mask));
    for (size_t i = 0; i < sizeof(secret); ++i) {
        secret[i] ^= mask[i];
    }
    holder_tag(secret, check);
    if (sodium_memcmp(check, tag, sizeof(check))) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Wrong holder secret");
        goto cleanup;
    }
    memcpy(out->id, id, HOLDER_ID_LEN);
    memcpy(out->secret, secret, HOLDER_SECRET_LEN);
    memcpy(out->wrap, tag + HOLDER_TAG_LEN, HOLDER_WRAP_LEN);
    holder_derive_aeskey(pin, pin_len, id, secret, out->aeskey, sizeof(out->aeskey));
    ok = true;

cleanup:
    SENSITIVE_POP(mask);
    SENSITIVE_POP(secret);
    if (!ok) {
        await_error_2("Computer's secret", "not accepted");
    }
    return ok;
}

// The result of authority_prove
typedef struct {
    uint8_t nonce[HOLDER_NONCE_LEN];
    uint8_t proof[SHA256_LEN];
} holder_proof_t;

void holder_proof_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const holder_proof_t* const r = (const holder_proof_t*)ctx;

    CborEncoder root;
    CborError cberr = cbor_encoder_create_map(container, &root, 2);
    JADE_ASSERT(cberr == CborNoError);
    add_bytes_to_map(&root, "nonce", r->nonce, sizeof(r->nonce));
    add_bytes_to_map(&root, "proof", r->proof, sizeof(r->proof));
    cberr = cbor_encoder_close_container(container, &root);
    JADE_ASSERT(cberr == CborNoError);
}

// Show a holder that this is the device that made its secret, before anybody enters a PIN here.  Asked for while the
// device is locked, and of any connection: the answer is of no use to one that does not know the secret itself, and
// says no more than that this device has this id, which auth_user tells too.
void authority_prove_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "authority_prove");
    if (keychain_has_temporary()) {
        jade_process_reject_message(process, CBOR_RPC_HW_LOCKED, "Not with the temporary signer");
        return;
    }
    GET_MSG_PARAMS(process);

    uint8_t id[HOLDER_ID_LEN];
    uint8_t host_nonce[HOLDER_NONCE_LEN];
    if (!rpc_get_n_bytes("id", &params, sizeof(id), id)
        || !rpc_get_n_bytes("nonce", &params, sizeof(host_nonce), host_nonce)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid holder id or nonce");
        goto cleanup;
    }
    holder_records_t records;
    const int idx = load_records(&records) ? find_record(&records, id) : -1;
    if (idx < 0) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Unknown holder");
        goto cleanup;
    }
    holder_proof_t reply;
    get_random(reply.nonce, sizeof(reply.nonce));
    holder_shared(HOLDER_TAG_PROOF, record_at(&records, idx) + HOLDER_ID_LEN, id, host_nonce, reply.nonce, reply.proof,
        sizeof(reply.proof));
    uint8_t buf[192]; // sufficient
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &reply, holder_proof_reply);

cleanup:
    return;
}

bool holder_refuse_bluetooth(jade_process_t* process)
{
    JADE_ASSERT(process);
    if (!jade_process_over_bluetooth(process)) {
        return false;
    }
#ifdef CONFIG_HAS_CAMERA
    jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Connect the cable for this, or use QR codes");
    await_error_2("Connect the cable for", "this, or use QR codes");
#else
    jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Connect the cable for this");
    await_error_2("Connect the cable", "for this");
#endif
    return true;
}

bool answer_seal_asked(jade_process_t* process, const CborValue* params, answer_seal_t* seal)
{
    JADE_ASSERT(process && params && seal);
    memset(seal, 0, sizeof(*seal));

    if (!rpc_has_field_data("holder", params) && !rpc_has_field_data("nonce", params)) {
        if (jade_process_over_bluetooth(process)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS,
                "Over Bluetooth this only goes out sealed. Update the program on your computer");
            return false;
        }
        return true;
    }
    if (!rpc_get_n_bytes("holder", params, sizeof(seal->id), seal->id)
        || !rpc_get_n_bytes("nonce", params, sizeof(seal->nonce), seal->nonce)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid holder id or nonce");
        return false;
    }
    holder_records_t records;
    if (!load_records(&records) || find_record(&records, seal->id) < 0) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Unknown holder");
        return false;
    }
    seal->on = true;
    return true;
}

typedef struct {
    const uint8_t* nonce;
    const uint8_t* sealed;
    size_t len;
} sealed_answer_t;

void sealed_answer_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const sealed_answer_t* const r = (const sealed_answer_t*)ctx;

    CborEncoder root;
    CborError cberr = cbor_encoder_create_map(container, &root, 2);
    JADE_ASSERT(cberr == CborNoError);
    add_bytes_to_map(&root, "nonce", r->nonce, HOLDER_NONCE_LEN);
    add_bytes_to_map(&root, "sealed", r->sealed, r->len);
    cberr = cbor_encoder_close_container(container, &root);
    JADE_ASSERT(cberr == CborNoError);
}

void answer_seal_reply(jade_process_t* process, const answer_seal_t* seal, const char* method, uint8_t* buf,
    const size_t buf_len, const void* reply, const cbor_encoder_fn_t reply_fn)
{
    JADE_ASSERT(process && seal && method && buf && buf_len > ANSWER_SEAL_EXTRA && reply && reply_fn);

    if (!seal->on) {
        jade_process_reply_to_message_result(&process->ctx, buf, buf_len, reply, reply_fn);
        wally_bzero(buf, buf_len);
        return;
    }

    CborEncoder encoder;
    cbor_encoder_init(&encoder, buf, buf_len - ANSWER_SEAL_EXTRA, 0);
    reply_fn(reply, &encoder);
    const size_t len = cbor_encoder_get_buffer_size(&encoder, buf);
    JADE_ASSERT(len && len <= buf_len - ANSWER_SEAL_EXTRA);

    uint8_t nonce[HOLDER_NONCE_LEN];
    get_random(nonce, sizeof(nonce));
    uint8_t key[SHA256_LEN];
    SENSITIVE_PUSH(key, sizeof(key));
    mbedtls_chachapoly_context ctx;
    SENSITIVE_PUSH(&ctx, sizeof(ctx));
    mbedtls_chachapoly_init(&ctx);

    holder_records_t records;
    const int idx = load_records(&records) ? find_record(&records, seal->id) : -1;
    bool ok = idx >= 0;
    if (ok) {
        holder_shared(HOLDER_TAG_ANSWER, record_at(&records, idx) + HOLDER_ID_LEN, seal->id, nonce, seal->nonce, key,
            sizeof(key));
        // The key is for this one answer, so the cipher's own nonce can be zero
        static const uint8_t ZERO[12] = { 0 };
        ok = !mbedtls_chachapoly_setkey(&ctx, key)
            && !mbedtls_chachapoly_encrypt_and_tag(
                &ctx, len, ZERO, (const uint8_t*)method, strlen(method), buf, buf, buf + len);
    }
    mbedtls_chachapoly_free(&ctx);
    SENSITIVE_POP(&ctx);
    SENSITIVE_POP(key);

    if (ok) {
        const sealed_answer_t sealed = { .nonce = nonce, .sealed = buf, .len = len + ANSWER_SEAL_EXTRA };
        const size_t out_len = sealed.len + sizeof(nonce) + 64;
        uint8_t* const out = JADE_MALLOC(out_len);
        jade_process_reply_to_message_result(&process->ctx, out, out_len, &sealed, sealed_answer_reply);
        free(out);
    } else {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to seal the answer");
    }
    wally_bzero(buf, buf_len);
}

void authority_list_holders_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "authority_list_holders");
    if (keychain_has_temporary()) {
        jade_process_reject_message(process, CBOR_RPC_HW_LOCKED, "Not with the temporary signer");
        return;
    }

    holder_records_t records;
    if (!load_records(&records)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "No holder recorded for this wallet");
        return;
    }
    uint8_t ids[HOLDERS_MAX * HOLDER_ID_LEN];
    get_ids(&records, ids);
    const holder_ids_t reply = { .ids = ids, .n_ids = records.n };
    uint8_t buf[128]; // sufficient
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &reply, holder_ids_reply);
}

void authority_remove_holder_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "authority_remove_holder");
    if (keychain_has_temporary()) {
        jade_process_reject_message(process, CBOR_RPC_HW_LOCKED, "Not with the temporary signer");
        return;
    }
    GET_MSG_PARAMS(process);

    uint8_t id[HOLDER_ID_LEN];
    if (!rpc_get_n_bytes("id", &params, sizeof(id), id)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid holder id");
        goto cleanup;
    }
    holder_records_t records;
    if (!load_records(&records)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "No holder recorded for this wallet");
        goto cleanup;
    }
    const int idx = find_record(&records, id);
    if (idx < 0) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Unknown holder");
        goto cleanup;
    }
    if (records.n == 1) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Cannot remove the last holder");
        await_error_2("Cannot remove", "the last computer");
        goto cleanup;
    }

    char idhex[2 * 4 + 1]; // enough of the id to tell holders apart
    for (size_t i = 0; i < 4; ++i) {
        snprintf(idhex + 2 * i, 3, "%02x", id[i]);
    }
    const char* question[] = { "Remove computer?", idhex };
    if (!await_yesno_activity("Remove Computer", question, 2, true)) {
        jade_process_reject_message(process, CBOR_RPC_USER_CANCELLED, "User declined to remove the holder");
        goto cleanup;
    }

    // Close up the list over the removed record
    memmove(records.data + idx * HOLDER_RECORD_LEN, records.data + (idx + 1) * HOLDER_RECORD_LEN,
        (records.n - idx - 1) * HOLDER_RECORD_LEN);
    --records.n;
    if (!save_records(&records)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to persist holders");
        await_error("Failed to persist holders");
        goto cleanup;
    }
    jade_process_reply_to_message_ok(process);

cleanup:
    return;
}
#endif // AMALGAMATED_BUILD

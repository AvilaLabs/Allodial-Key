#ifndef AMALGAMATED_BUILD
#include "../jade_assert.h"
#include "../keychain.h"
#include "../list_store.h"
#include "../process.h"
#include "../utils/cbor_rpc.h"
#include "../write_limit.h"

#include <string.h>

#include "process_utils.h"

#define LIST_PART_LEN 2048
#define LIST_WRITE_PERIOD_MS (10 * 60 * 1000)

// The list being taken in, part by part
static struct {
    size_t size; // 0 if none is
    size_t part; // the next one
    bool kept; // it is the one kept already: nothing is written
    uint8_t hash[LIST_HASH_LEN];
} list_due;

// Flash wears out, and no approval is asked for a new list.  Locking the device changes nothing here, and starting it
// again takes the PIN before a list can be written.
static write_limit_t list_writes;

typedef struct {
    size_t size;
    uint8_t hash[LIST_HASH_LEN];
    size_t len;
    uint8_t data[LIST_PART_LEN];
} list_part_t;

void site_list_reply(const void* ctx, CborEncoder* container)
{
    JADE_ASSERT(ctx);
    const list_part_t* const r = (const list_part_t*)ctx;
    CborEncoder map;
    CborError cberr = cbor_encoder_create_map(container, &map, 3);
    JADE_ASSERT(cberr == CborNoError);
    add_uint_to_map(&map, "size", r->size);
    add_bytes_to_map(&map, "hash", r->hash, sizeof(r->hash));
    add_bytes_to_map(&map, "data", r->data, r->len);
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

// How long a part of a list is, or 0 if it has no such part
static size_t part_len(const size_t size, const size_t part)
{
    if (part > LIST_MAX_LEN / LIST_PART_LEN || part * LIST_PART_LEN >= size) {
        return 0;
    }
    const size_t left = size - part * LIST_PART_LEN;
    return left < LIST_PART_LEN ? left : LIST_PART_LEN;
}

// No approval is asked for either of these: what goes over is sealed, and the computer has it anyway.  Anyone can
// load a temporary wallet, with no PIN: it has nothing to do with the list.
void authority_get_list_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "authority_get_list");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    if (keychain_has_temporary()) {
        jade_process_reject_message(process, CBOR_RPC_HW_LOCKED, "Not with the temporary signer");
        return;
    }
    list_part_t* const r = JADE_CALLOC(1, sizeof(list_part_t));
    jade_process_free_on_exit(process, r);
    uint8_t* const buf = JADE_MALLOC(LIST_PART_LEN + 256);
    jade_process_free_on_exit(process, buf);
    GET_MSG_PARAMS(process);

    uint32_t part;
    list_store_info(&r->size, r->hash, sizeof(r->hash));
    if (!rpc_get_uint32("part", &params, &part) || (part && !part_len(r->size, part))) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid part");
        goto cleanup;
    }
    r->len = part_len(r->size, part);
    if (r->len && !list_store_read(part * LIST_PART_LEN, r->data, r->len)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to read the list");
        goto cleanup;
    }
    jade_process_reply_to_message_result(&process->ctx, buf, LIST_PART_LEN + 256, r, site_list_reply);

cleanup:
    return;
}

void authority_put_list_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "authority_put_list");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    if (keychain_has_temporary()) {
        jade_process_reject_message(process, CBOR_RPC_HW_LOCKED, "Not with the temporary signer");
        return;
    }
    GET_MSG_PARAMS(process);

    uint32_t size, part;
    uint8_t was[LIST_HASH_LEN], hash[LIST_HASH_LEN];
    const uint8_t* data = NULL;
    size_t data_len = 0;
    rpc_get_bytes_ptr("data", &params, &data, &data_len);
    if (!rpc_get_n_bytes("was", &params, sizeof(was), was) || !rpc_get_n_bytes("hash", &params, sizeof(hash), hash)
        || !rpc_get_uint32("size", &params, &size) || !rpc_get_uint32("part", &params, &part) || !size
        || size > LIST_MAX_LEN || !data || !data_len || data_len != part_len(size, part)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid list");
        goto cleanup;
    }
    if (!part) {
        size_t kept_size;
        uint8_t kept[LIST_HASH_LEN];
        list_store_info(&kept_size, kept, sizeof(kept));
        list_due.size = 0;
        if (memcmp(kept, was, sizeof(kept))) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "The list has changed");
            goto cleanup;
        }
        list_due.kept = size == kept_size && !memcmp(kept, hash, sizeof(kept));
        if (!list_due.kept
            && !write_limit_take(&list_writes, xTaskGetTickCount(), LIST_WRITE_PERIOD_MS / portTICK_PERIOD_MS)) {
            jade_process_reject_message(process, CBOR_RPC_TOO_OFTEN, "Too many changes to the list for now");
            goto cleanup;
        }
        if (!list_due.kept && !list_store_begin(size)) {
            jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to write the list");
            goto cleanup;
        }
        list_due.size = size;
        list_due.part = 0;
        memcpy(list_due.hash, hash, sizeof(hash));
    }
    if (list_due.size != size || list_due.part != part || memcmp(list_due.hash, hash, sizeof(hash))) {
        list_due.size = 0;
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Not the next part");
        goto cleanup;
    }
    ++list_due.part;
    const bool last = !part_len(size, list_due.part);
    const bool ok = list_due.kept
        || (list_store_write(part * LIST_PART_LEN, data, data_len)
            && (!last || list_store_end(size, hash, sizeof(hash))));
    if (last || !ok) {
        list_due.size = 0;
    }
    if (!ok) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to write the list");
        goto cleanup;
    }
    jade_process_reply_to_message_ok(process);

cleanup:
    return;
}
#endif // AMALGAMATED_BUILD

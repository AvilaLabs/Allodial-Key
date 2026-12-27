#ifndef AMALGAMATED_BUILD
#include "list_store.h"
#include "jade_assert.h"

#include <esp_partition.h>
#include <mbedtls/sha256.h>
#include <string.h>

#define LIST_PARTITION_SUBTYPE 0x40 // as in partitions.csv
#define LIST_MAGIC 0x314c4b41 // "AKL1"

// Two places take turns.  The header is written last, so one without the right hash was cut short.
typedef struct {
    uint32_t magic;
    uint32_t turn;
    uint32_t size;
    uint8_t hash[LIST_HASH_LEN];
} list_header_t;
_Static_assert(sizeof(list_header_t) <= LIST_HEADER_LEN, "header length");

static struct {
    bool looked;
    int slot; // -1 for none
    list_header_t header;
} list_kept;

static const esp_partition_t* list_partition(void)
{
    const esp_partition_t* const p
        = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, (esp_partition_subtype_t)LIST_PARTITION_SUBTYPE, NULL);
    return p && p->size >= 2 * LIST_SLOT_LEN ? p : NULL;
}

static bool list_hash(const esp_partition_t* p, const int slot, const size_t size, uint8_t* hash)
{
    uint8_t buf[256];
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    bool ok = !mbedtls_sha256_starts(&ctx, 0);
    for (size_t at = 0; ok && at < size; at += sizeof(buf)) {
        const size_t n = size - at < sizeof(buf) ? size - at : sizeof(buf);
        ok = esp_partition_read(p, slot * LIST_SLOT_LEN + LIST_HEADER_LEN + at, buf, n) == ESP_OK
            && !mbedtls_sha256_update(&ctx, buf, n);
    }
    ok = ok && !mbedtls_sha256_finish(&ctx, hash);
    mbedtls_sha256_free(&ctx);
    return ok;
}

static void list_look(void)
{
    if (list_kept.looked) {
        return;
    }
    list_kept.looked = true;
    list_kept.slot = -1;
    memset(&list_kept.header, 0, sizeof(list_kept.header));
    const esp_partition_t* const p = list_partition();
    for (int slot = 0; p && slot < 2; ++slot) {
        list_header_t h;
        uint8_t hash[LIST_HASH_LEN];
        if (esp_partition_read(p, slot * LIST_SLOT_LEN, &h, sizeof(h)) == ESP_OK && h.magic == LIST_MAGIC && h.size
            && h.size <= LIST_MAX_LEN && (list_kept.slot < 0 || (int32_t)(h.turn - list_kept.header.turn) > 0)
            && list_hash(p, slot, h.size, hash) && !memcmp(hash, h.hash, sizeof(hash))) {
            list_kept.slot = slot;
            list_kept.header = h;
        }
    }
}

void list_store_info(size_t* size, uint8_t* hash, const size_t hash_len)
{
    JADE_ASSERT(size);
    JADE_ASSERT(hash);
    JADE_ASSERT(hash_len == LIST_HASH_LEN);
    list_look();
    *size = list_kept.header.size;
    memcpy(hash, list_kept.header.hash, hash_len);
}

bool list_store_read(const size_t offset, uint8_t* output, const size_t len)
{
    JADE_ASSERT(output);
    list_look();
    const esp_partition_t* const p = list_partition();
    return p && list_kept.slot >= 0 && offset <= list_kept.header.size && len <= list_kept.header.size - offset
        && esp_partition_read(p, list_kept.slot * LIST_SLOT_LEN + LIST_HEADER_LEN + offset, output, len) == ESP_OK;
}

static int list_spare(void)
{
    list_look();
    return list_kept.slot == 0 ? 1 : 0;
}

bool list_store_begin(const size_t size)
{
    const esp_partition_t* const p = list_partition();
    return p && size && size <= LIST_MAX_LEN
        && esp_partition_erase_range(p, list_spare() * LIST_SLOT_LEN, LIST_SLOT_LEN) == ESP_OK;
}

bool list_store_write(const size_t offset, const uint8_t* data, const size_t len)
{
    JADE_ASSERT(data);
    const esp_partition_t* const p = list_partition();
    return p && offset <= LIST_MAX_LEN && len <= LIST_MAX_LEN - offset
        && esp_partition_write(p, list_spare() * LIST_SLOT_LEN + LIST_HEADER_LEN + offset, data, len) == ESP_OK;
}

bool list_store_end(const size_t size, const uint8_t* hash, const size_t hash_len)
{
    JADE_ASSERT(hash);
    JADE_ASSERT(hash_len == LIST_HASH_LEN);
    const esp_partition_t* const p = list_partition();
    const int slot = list_spare();
    list_header_t h = { .magic = LIST_MAGIC, .turn = list_kept.header.turn + 1, .size = size };
    uint8_t found[LIST_HASH_LEN];
    if (!p || !size || size > LIST_MAX_LEN || !list_hash(p, slot, size, found) || memcmp(found, hash, sizeof(found))) {
        return false;
    }
    memcpy(h.hash, hash, sizeof(h.hash));
    const bool ok = esp_partition_write(p, slot * LIST_SLOT_LEN, &h, sizeof(h)) == ESP_OK;
    list_kept.looked = false; // see what is there now
    list_look();
    return ok && list_kept.slot == slot;
}

bool list_store_erase(void)
{
    list_kept.looked = false;
    const esp_partition_t* const p = list_partition();
    return !p || esp_partition_erase_range(p, 0, 2 * LIST_SLOT_LEN) == ESP_OK;
}
#endif // AMALGAMATED_BUILD

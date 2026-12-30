#ifndef AMALGAMATED_BUILD
#include "origins.h"

#include <string.h>

#define ORIGINS_VERSION 1

bool origin_valid(const uint8_t value)
{
    const uint8_t from = value & ~ORIGIN_TYPED_BACK;
    return value && (!from || from == ORIGIN_TYPED_IN || from == ORIGIN_MADE_HERE);
}

static size_t place_of(const origins_t* origins, const uint8_t* id)
{
    size_t i = 0;
    while (i < origins->count && memcmp(origins->at[i].id, id, ORIGIN_ID_LEN)) {
        ++i;
    }
    return i;
}

uint8_t origins_find(const origins_t* origins, const uint8_t* id)
{
    const size_t i = place_of(origins, id);
    return i < origins->count ? origins->at[i].value : ORIGIN_NOT_KNOWN;
}

void origins_put(origins_t* origins, const uint8_t* id, const uint8_t value)
{
    if (!origin_valid(value)) {
        return;
    }
    size_t i = place_of(origins, id);
    if (i == ORIGINS_MAX) {
        memmove(origins->at, origins->at + 1, (ORIGINS_MAX - 1) * sizeof(origin_t));
        i = --origins->count;
    }
    if (i == origins->count) {
        memcpy(origins->at[i].id, id, ORIGIN_ID_LEN);
        ++origins->count;
    }
    origins->at[i].value = value;
}

size_t origins_write(const origins_t* origins, uint8_t* out)
{
    out[0] = ORIGINS_VERSION;
    out[1] = origins->count;
    for (size_t i = 0; i < origins->count; ++i) {
        memcpy(out + ORIGINS_LEN(i), origins->at[i].id, ORIGIN_ID_LEN);
        out[ORIGINS_LEN(i) + ORIGIN_ID_LEN] = origins->at[i].value;
    }
    return ORIGINS_LEN(origins->count);
}

bool origins_read(const uint8_t* bytes, const size_t len, origins_t* origins)
{
    memset(origins, 0, sizeof(*origins));
    bool ok = len >= ORIGINS_LEN(1) && bytes[0] == ORIGINS_VERSION && bytes[1] <= ORIGINS_MAX && len == ORIGINS_LEN(bytes[1]);
    for (size_t i = 0; ok && i < bytes[1]; ++i) {
        const uint8_t* const id = bytes + ORIGINS_LEN(i);
        ok = origin_valid(id[ORIGIN_ID_LEN]) && place_of(origins, id) == origins->count; // (each one once)
        if (ok) {
            origins_put(origins, id, id[ORIGIN_ID_LEN]);
        }
    }
    if (!ok) {
        memset(origins, 0, sizeof(*origins));
    }
    return ok;
}
#endif // AMALGAMATED_BUILD

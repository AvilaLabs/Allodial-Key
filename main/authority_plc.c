#ifndef AMALGAMATED_BUILD
#include "authority_plc.h"

#include <string.h>

typedef struct {
    const uint8_t* p;
    size_t left;
    bool ok;
} plc_reader_t;

// The head of an item of this major type, in its shortest form
static size_t plc_head(plc_reader_t* r, const uint8_t major)
{
    if (!r->ok || !r->left || r->p[0] >> 5 != major) {
        r->ok = false;
        return 0;
    }
    const uint8_t info = r->p[0] & 0x1f;
    const size_t more = info < 24 ? 0 : info == 24 ? 1 : info == 25 ? 2 : SIZE_MAX;
    if (more == SIZE_MAX || r->left < 1 + more) { // nothing here has a length of more than two bytes
        r->ok = false;
        return 0;
    }
    const size_t n = more == 0 ? info : more == 1 ? r->p[1] : ((size_t)r->p[1] << 8) | r->p[2];
    if ((more == 1 && n < 24) || (more == 2 && n < 256)) {
        r->ok = false;
        return 0;
    }
    r->p += 1 + more;
    r->left -= 1 + more;
    return n;
}

static auth_text_t plc_text(plc_reader_t* r)
{
    auth_text_t t = { .s = NULL, .len = 0 };
    const size_t n = plc_head(r, 3);
    if (!r->ok || n < 1 || n > AUTH_PLC_TEXT_MAX || n > r->left) {
        r->ok = false;
        return t;
    }
    for (size_t i = 0; i < n; ++i) {
        if (r->p[i] <= 0x20 || r->p[i] > 0x7e) {
            r->ok = false;
            return t;
        }
    }
    t.s = (const char*)r->p;
    t.len = n;
    r->p += n;
    r->left -= n;
    return t;
}

static bool plc_is(const auth_text_t* t, const char* word) { return t->len == strlen(word) && !memcmp(t->s, word, t->len); }

static void plc_word(plc_reader_t* r, const char* word)
{
    const auth_text_t t = plc_text(r);
    r->ok = r->ok && plc_is(&t, word);
}

static size_t plc_count(plc_reader_t* r, const uint8_t major, const size_t max)
{
    const size_t n = plc_head(r, major);
    r->ok = r->ok && n <= max;
    return r->ok ? n : 0;
}

// The names in a map come shorter first, and those of one length in the order of their bytes
static bool plc_after(const auth_text_t* a, const auth_text_t* b)
{
    return a->len != b->len ? a->len > b->len : memcmp(a->s, b->s, a->len) > 0;
}

// did:key: and a multibase string of base58 characters
static bool plc_key_valid(const auth_text_t* t)
{
    static const char start[] = "did:key:z";
    const size_t skip = sizeof(start) - 1;
    if (t->len <= skip || memcmp(t->s, start, skip)) {
        return false;
    }
    for (size_t i = skip; i < t->len; ++i) {
        const char c = t->s[i];
        const bool good = (c >= '1' && c <= '9') || (c >= 'A' && c <= 'Z' && c != 'I' && c != 'O')
            || (c >= 'a' && c <= 'z' && c != 'l');
        if (!good) {
            return false;
        }
    }
    return true;
}

bool auth_text_same(const auth_text_t* a, const auth_text_t* b)
{
    return a->len == b->len && (!a->len || !memcmp(a->s, b->s, a->len));
}

bool auth_plc_did_valid(const char* did, const size_t len)
{
    static const char start[] = "did:plc:";
    if (!did || len != AUTH_PLC_DID_LEN || memcmp(did, start, sizeof(start) - 1)) {
        return false;
    }
    for (size_t i = sizeof(start) - 1; i < len; ++i) {
        if (!((did[i] >= 'a' && did[i] <= 'z') || (did[i] >= '2' && did[i] <= '7'))) {
            return false;
        }
    }
    return true;
}

bool auth_plc_parse(const uint8_t* data, const size_t len, auth_plc_op_t* op)
{
    if (!op) {
        return false;
    }
    memset(op, 0, sizeof(*op));
    if (!data || !len || len > AUTH_PLC_OP_MAX) {
        return false;
    }
    plc_reader_t r = { .p = data, .left = len, .ok = true };

    // {sig?, prev, type, services, alsoKnownAs, rotationKeys, verificationMethods}: always in this order
    const size_t fields = plc_head(&r, 5);
    if (!r.ok || (fields != 6 && fields != 7)) {
        return false;
    }
    if (fields == 7) {
        plc_word(&r, "sig");
        op->sig = plc_text(&r);
    }
    plc_word(&r, "prev");
    if (r.ok && r.left && r.p[0] == 0xf6) { // null
        ++r.p;
        --r.left;
    } else {
        op->prev = plc_text(&r);
        r.ok = r.ok && op->prev.len == AUTH_PLC_CID_LEN;
    }
    plc_word(&r, "type");
    plc_word(&r, "plc_operation");

    plc_word(&r, "services");
    op->n_services = plc_count(&r, 5, AUTH_PLC_ITEMS_MAX);
    for (size_t i = 0; r.ok && i < op->n_services; ++i) {
        auth_plc_service_t* const v = &op->services[i];
        v->name = plc_text(&r);
        r.ok = r.ok && (!i || plc_after(&v->name, &op->services[i - 1].name)) && plc_head(&r, 5) == 2;
        plc_word(&r, "type");
        v->type = plc_text(&r);
        plc_word(&r, "endpoint");
        v->endpoint = plc_text(&r);
    }

    plc_word(&r, "alsoKnownAs");
    op->n_names = plc_count(&r, 4, AUTH_PLC_ITEMS_MAX);
    for (size_t i = 0; r.ok && i < op->n_names; ++i) {
        op->names[i] = plc_text(&r);
        for (size_t j = 0; j < i; ++j) {
            r.ok = r.ok && !auth_text_same(&op->names[i], &op->names[j]);
        }
    }

    plc_word(&r, "rotationKeys");
    op->n_keys = plc_count(&r, 4, AUTH_PLC_KEYS_MAX);
    r.ok = r.ok && op->n_keys;
    for (size_t i = 0; r.ok && i < op->n_keys; ++i) {
        op->keys[i] = plc_text(&r);
        r.ok = r.ok && plc_key_valid(&op->keys[i]);
        for (size_t j = 0; j < i; ++j) {
            r.ok = r.ok && !auth_text_same(&op->keys[i], &op->keys[j]);
        }
    }

    plc_word(&r, "verificationMethods");
    op->n_methods = plc_count(&r, 5, AUTH_PLC_ITEMS_MAX);
    for (size_t i = 0; r.ok && i < op->n_methods; ++i) {
        auth_plc_method_t* const m = &op->methods[i];
        m->name = plc_text(&r);
        r.ok = r.ok && (!i || plc_after(&m->name, &op->methods[i - 1].name));
        m->key = plc_text(&r);
        r.ok = r.ok && plc_key_valid(&m->key);
    }
    if (!r.ok || r.left) {
        memset(op, 0, sizeof(*op));
        return false;
    }
    return true;
}

size_t auth_plc_key_index(const auth_plc_op_t* op, const auth_text_t* key)
{
    size_t i = 0;
    while (i < op->n_keys && !auth_text_same(&op->keys[i], key)) {
        ++i;
    }
    return i;
}

void auth_plc_cid(const uint8_t hash[32], char out[AUTH_PLC_CID_LEN + 1])
{
    static const char letters[] = "abcdefghijklmnopqrstuvwxyz234567";
    static const uint8_t start[4] = { 0x01, 0x71, 0x12, 0x20 }; // version 1, DAG-CBOR, SHA-256, 32 bytes
    size_t n = 0;
    uint32_t bits = 0;
    int have = 0;
    out[n++] = 'b';
    for (size_t i = 0; i < sizeof(start) + 32; ++i) {
        bits = (bits << 8) | (i < sizeof(start) ? start[i] : hash[i - sizeof(start)]);
        have += 8;
        while (have >= 5) {
            have -= 5;
            out[n++] = letters[(bits >> have) & 31];
        }
        bits &= (1u << have) - 1;
    }
    out[n++] = letters[(bits << (5 - have)) & 31]; // 36 bytes leave 3 bits over
    out[n] = '\0';
}
#endif // AMALGAMATED_BUILD

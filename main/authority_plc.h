#ifndef AUTHORITY_PLC_H_
#define AUTHORITY_PLC_H_

// Public accounts of the AT Protocol, which Bluesky uses (docs/PUBLIC.md).  Such an account has a record in a
// public directory: its name, its server, and up to five keys that may change the record.  Each version of the
// record is an operation that names the one before by hash and is signed by one of that one's keys.
//
// This reads operations: DAG-CBOR, in the only form that has one encoding, so that what is read and shown is all
// that is signed.  Anything else is refused, also what the directory would take.  No device dependencies: built and
// checked on the host too.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AUTH_PLC_DID_LEN 32 // "did:plc:" and 24 characters of base32
#define AUTH_PLC_OP_MAX 7500 // the directory's own limit
#define AUTH_PLC_KEYS_MAX 5
#define AUTH_PLC_ITEMS_MAX 10
#define AUTH_PLC_TEXT_MAX 256
#define AUTH_PLC_CID_LEN 59 // "b" and 36 bytes of base32
#define AUTH_PLC_KEY_MAX 64 // a did:key of the curves the directory takes has 57 characters

// Printable ASCII with no space, inside the operation it was read from.  Not NUL-terminated
typedef struct {
    const char* s;
    size_t len;
} auth_text_t;

typedef struct {
    auth_text_t name, key;
} auth_plc_method_t;

typedef struct {
    auth_text_t name, type, endpoint;
} auth_plc_service_t;

typedef struct {
    auth_text_t sig; // len 0: not signed
    auth_text_t prev; // len 0: the first operation
    size_t n_keys, n_names, n_methods, n_services;
    auth_text_t keys[AUTH_PLC_KEYS_MAX]; // may change the record, the first one over all others
    auth_text_t names[AUTH_PLC_ITEMS_MAX];
    auth_plc_method_t methods[AUTH_PLC_ITEMS_MAX]; // "atproto": what signs the posts
    auth_plc_service_t services[AUTH_PLC_ITEMS_MAX]; // "atproto_pds": the server
} auth_plc_op_t;

bool auth_text_same(const auth_text_t* a, const auth_text_t* b);

bool auth_plc_did_valid(const char* did, size_t len);

// 'op' then points into 'data'
bool auth_plc_parse(const uint8_t* data, size_t len, auth_plc_op_t* op);

// Which of the keys this is, or n_keys
size_t auth_plc_key_index(const auth_plc_op_t* op, const auth_text_t* key);

// What the next operation calls the one with this SHA-256.  NUL-terminated
void auth_plc_cid(const uint8_t hash[32], char out[AUTH_PLC_CID_LEN + 1]);

#endif /* AUTHORITY_PLC_H_ */

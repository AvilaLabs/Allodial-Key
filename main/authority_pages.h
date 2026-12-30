#ifndef AUTHORITY_PAGES_H_
#define AUTHORITY_PAGES_H_

// The text of every screen the user sees before the device shares a key or
// signs.  The user steps through all pages before the accept button appears.
// No device dependencies: built and checked on the host too.

#include "authority_message.h"
#include "authority_plc.h"

#define AUTH_PAGE_TITLE_MAX 20
#define AUTH_MARK_LEN 8
#define AUTH_PAGE_BODY_MAX 100
// More are refused.  Every page of a request stays in memory until it is answered, and on a T-Display with 66 kB free
// that is enough for about 45.  A person would not read so many with care either
#define AUTH_PAGES_MAX 30

// Text area every page must fit, in pixels and lines of the default font
// (DejaVuSans18, 18 px).  Smallest supported screen: 240x135, the message
// area below the title bar, less the 2 px side margins and a safety margin.
#define AUTH_TEXT_WIDTH 228
#define AUTH_TEXT_LINES 5

// Lines 'len' bytes of 's' take when drawn (SIZE_MAX if any byte cannot be drawn)
size_t auth_text_lines(const char* s, size_t len);
bool auth_text_fits(const char* s, size_t len);

typedef enum {
    AUTH_REQ_SHARE_KEY, // owner public key for (wallet, context)
    AUTH_REQ_SIGN, // owner signature on (context, message)
    AUTH_REQ_REPLACE, // owner signature replacing the everyday key for context with generation g
    AUTH_REQ_WATCHONLY, // the wallet's watch-only key
    AUTH_REQ_EVERYDAY, // the wallet's everyday branch for generation g
    AUTH_REQ_SIGNUP, // owner signature creating an account at context, with the everyday key of generation g
    AUTH_REQ_CONTACT, // owner signature setting or removing the contact address at context
    AUTH_REQ_SWAP, // owner signature putting the keys of the seed now in a slot in place of its old ones at context
    AUTH_REQ_PASSWORD, // the password of a site, by its number
    AUTH_REQ_MOVE, // owner signatures moving the account at context to the keys of this device's seeds
    AUTH_REQ_PASSKEY_NEW, // a new passkey for a site
    AUTH_REQ_PASSKEY_USE, // signing in at a site with a passkey
    AUTH_REQ_PLC_KEY, // this device's key for a public account
    AUTH_REQ_PLC, // changing the record of a public account
    AUTH_REQ_LOCK, // the key of one locked file
    AUTH_REQ_WAYS, // owner signature that allows no other way in at context, or allows them again
    AUTH_REQ_MANY, // owner signatures that tell many contacts of new keys at once
} auth_req_kind_t;

// MANY: a wallet, its new generation and the last one that this device can see was in use
typedef struct {
    uint32_t wallet, generation, last, sequence; // sequence: a move
    bool unseen; // too far above the last one to go on without a page about it
} auth_many_wallet_t;

typedef struct {
    uint8_t n_wallets;
    const auth_many_wallet_t* wallet;
    uint16_t names;
    bool move;
    // The names aren't pages, and are only shown when somebody wants to see them
    void (*name_at)(const void* ctx, size_t i, char* out, size_t out_len);
    const void* ctx;
} auth_many_t;

typedef struct {
    auth_req_kind_t kind;
    uint32_t wallet;
    uint32_t generation; // REPLACE, EVERYDAY, SIGNUP, MOVE
    const char* context; // SHARE_KEY, SIGN, REPLACE, SIGNUP, CONTACT, SWAP, MOVE, WAYS; PASSWORD, PASSKEY_*: the site; PLC_*: the DID; LOCK: the program
    size_t context_len;
    const char* message; // SIGN; LOCK: the label of the file
    size_t message_len;
    const uint8_t* hash; // SIGN, REPLACE, SIGNUP, CONTACT, SWAP, MOVE, WAYS: the signed hash; its first 8 hex digits are shown (NULL: zeros)
    const uint8_t* challenge; // SIGNUP: AUTH_CHALLENGE_LEN bytes, shown in full
    uint32_t sequence; // CONTACT, SWAP, MOVE, WAYS; PASSWORD: its number
    const char* address; // CONTACT: NULL removes the contact address
    size_t address_len;
    bool ways_none; // WAYS: no other way in, or else allowed again
    // The key set (docs/DESIGN.md).  With 'slots' (n) 1 or 0 these are not shown and a request reads as it
    // always has; with more, every request that signs says "m of n" and which seeds sign, SHARE_KEY and
    // WATCHONLY say which seed, EVERYDAY says it gives one branch per seed
    uint8_t slots; // n
    uint8_t threshold; // m
    uint8_t slot; // SHARE_KEY, WATCHONLY, SWAP: the seed's slot (1 to n)
    uint8_t signers[AUTH_SLOTS_MAX]; // the slots that sign, in order
    uint8_t signer_count;
    // The old seeds (docs/DESIGN.md): bit slot - 1 is set for each signer whose old seed signs, and for SHARE_KEY
    // the slot's key is the old seed's.  A request with none reads as it always has; with one, a page says so
    // (also for a single seed).  Always a subset of the signers, and none for a sign-up.  For PASSWORD, LOCK and
    // PASSKEY_USE: not zero if the old seeds are used.
    uint16_t old;
    // MOVE: bit slot - 1 is set for each seed that signs for the keys the account has now, on top of the signers,
    // who sign for the keys it gets.  None when those keys are not on this device.
    uint16_t old_keys;
    // PASSWORD, LOCK: how many of the seeds, from the first, it is made of.  Shown if that is not all of them.
    uint8_t seeds;
    // EVERYDAY: the mark of each seed (AUTH_MARK_LEN bytes) and where it comes from (origins.h).  NULL: not shown
    const uint8_t (*marks)[AUTH_MARK_LEN];
    const uint8_t* origins;
    // PLC: the record as it is and as it would be, and this device's key in each.  Every difference is shown.
    const auth_plc_op_t* plc_from;
    const auth_plc_op_t* plc_to;
    auth_text_t plc_key_from;
    auth_text_t plc_key_to;
    const auth_many_t* many; // MANY
} auth_request_t;

// How many of the pages, from the first, are warnings.  On those the answer that is selected at first is no
size_t auth_pages_careful(const auth_request_t* req);

// Number of pages, 0 if any page cannot be shown in full (the device then refuses)
size_t auth_pages_count(const auth_request_t* req);
// Page i: title and body as NUL-terminated strings
bool auth_page(const auth_request_t* req, size_t i, char* title, size_t title_len, char* body, size_t body_len);

#endif /* AUTHORITY_PAGES_H_ */

#ifndef HOLDER_H_
#define HOLDER_H_

#include "../process.h"
#include "../storage.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define HOLDER_ID_LEN 16
#define HOLDER_SECRET_LEN 32
#define HOLDER_TAG_LEN 32
#define HOLDER_NONCE_LEN 32

// The second factor for unlocking: a long random secret kept by one of the
// user's own computers (a "holder"), combined here with the PIN.  Up to
// HOLDERS_MAX holders (say a computer and a phone) can each unlock the wallet.
//
// The keychain is stored under a random wallet key K.  Each holder's record
// keeps K wrapped under a key made from the PIN and that holder's secret.
// Nothing else is kept on the device: the secrets are never stored here, only
// a tag to tell whether a secret is the right one.  The holder can make the same
// tag, and nobody else can.  With it the device proves to the holder that it is
// the right one (authority_prove), and the secret comes back masked by it, so it
// is of no use to whoever stands in between.  See holder.c.

// What an unlock finds out about the holder that answered
typedef struct {
    uint8_t id[HOLDER_ID_LEN];
    uint8_t secret[HOLDER_SECRET_LEN];
    uint8_t aeskey[32]; // from the PIN and the secret
    uint8_t wrap[HOLDER_WRAP_LEN]; // K, wrapped under aeskey
} holder_unlock_t;

// Unlock: offer the host the recorded ids, take the id and masked secret it answers with
// and derive the key that unwraps the wallet key.  A wrong id or secret is refused
// here, before the keychain is touched, so it never costs a PIN attempt.
// Replies to the message itself on failure; silent if the host cancelled.
bool holder_get(jade_process_t* process, const uint8_t* pin, size_t pin_len, holder_unlock_t* out);

// New holder: make an id and secret and hand them to the host.  True only once the
// host confirms it has stored them; nothing is recorded here.
bool holder_new(jade_process_t* process, uint8_t* id, uint8_t* secret);

// An answer that carries a secret, for the computer it is for only.  It names one of its holder ids and a nonce
// with the request, and gets {nonce, sealed}: the usual answer in ChaCha20-Poly1305, under a key that the two
// make from the tag and both nonces.  This device's nonce is new for every answer, so no key is used twice.
typedef struct {
    bool on;
    uint8_t id[HOLDER_ID_LEN];
    uint8_t nonce[HOLDER_NONCE_LEN]; // the holder's
} answer_seal_t;

// What the request says about it, before anybody is asked anything.  False, and the message rejected, if the
// holder is not known here, or the answer would go over Bluetooth without a seal.
bool answer_seal_asked(jade_process_t* process, const CborValue* params, answer_seal_t* seal);
// Encode the answer in buf (which needs ANSWER_SEAL_EXTRA bytes of room behind it), and send it, sealed if that was
// asked for.  Clears buf.
#define ANSWER_SEAL_EXTRA 16
void answer_seal_reply(jade_process_t* process, const answer_seal_t* seal, const char* method, uint8_t* buf,
    size_t buf_len, const void* reply, cbor_encoder_fn_t reply_fn);

// A new holder's secret goes out in the clear, as nothing is shared before it, so never by Bluetooth.  True if the
// message came that way: then it is rejected, and the screen says to use a cable.
bool holder_refuse_bluetooth(jade_process_t* process);

void holder_derive_aeskey(const uint8_t* pin, size_t pin_len, const uint8_t* id, const uint8_t* secret,
    uint8_t* aeskey, size_t aes_len);

// A record (HOLDER_RECORD_LEN) for this holder and PIN; needs the wallet key in memory
bool holder_make_record(
    const uint8_t* id, const uint8_t* secret, const uint8_t* pin, size_t pin_len, uint8_t* record);

// Replace all the records with this one / add this one (false if HOLDERS_MAX or the id is held)
bool holder_save_only(const uint8_t* record);
bool holder_append(const uint8_t* record);
size_t holder_count(void);

#endif /* HOLDER_H_ */

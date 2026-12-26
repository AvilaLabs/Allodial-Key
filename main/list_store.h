#ifndef LIST_STORE_H_
#define LIST_STORE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// The list of sites that the apps carry from one to the other through the device (docs/PASSWORDS.md section 3): bytes
// sealed under the everyday key, which the device neither opens nor needs.  They have a partition of their own, away
// from the seed.
#define LIST_HASH_LEN 32
#define LIST_SLOT_LEN (7 * 4096)
#define LIST_HEADER_LEN 64
#define LIST_MAX_LEN (LIST_SLOT_LEN - LIST_HEADER_LEN)

// The size of the list kept, and its SHA-256.  Zeros if there is none.
void list_store_info(size_t* size, uint8_t* hash, size_t hash_len);
bool list_store_read(size_t offset, uint8_t* output, size_t len);

// A new one, written beside the one kept, which stays until list_store_end() found the new one whole.
bool list_store_begin(size_t size);
bool list_store_write(size_t offset, const uint8_t* data, size_t len);
bool list_store_end(size_t size, const uint8_t* hash, size_t hash_len);

bool list_store_erase(void);

#endif /* LIST_STORE_H_ */

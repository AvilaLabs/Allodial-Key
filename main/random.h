#ifndef RANDOM_H_
#define RANDOM_H_

#include "jade_assert.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void refeed_entropy(const void* additional, size_t len);
void get_random(void* bytes_out, size_t len);
uint8_t get_uniform_random_byte(uint8_t upper_bound);

// Adapter between 'get_random()' and the mbedtls RNG function interface
int random_mbedtls_cb(void* ctx, uint8_t* buf, size_t len);

// this function needs to be called first thing when starting up
void random_start_collecting(void);

// this function needs to be called before any randomness is requested
void random_full_initialization(void);

// Reads a few thousand bytes straight from the chip's noise source and mixes them in.  Returns false if they are
// plainly not noise, and then no seed may be made: see noise_check.c for what it can and cannot notice.
bool random_test_noise(void) WARN_UNUSED_RESULT;

#endif /* RANDOM_H_ */

#ifndef NOISE_CHECK_H_
#define NOISE_CHECK_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NOISE_WORDS 1024

// Whether the raw output of a noise source is plainly not noise (false), see noise_check.c
bool noise_looks_right(const uint32_t* words, size_t num);

#endif /* NOISE_CHECK_H_ */

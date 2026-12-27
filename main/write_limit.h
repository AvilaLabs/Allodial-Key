#ifndef WRITE_LIMIT_H_
#define WRITE_LIMIT_H_

#include <stdbool.h>
#include <stdint.h>

// How often a connected computer may have the flash written when nobody is asked: so many times at once, and then once
// more for each period that passes.  In memory only.  All zeros is a limit that nothing has been taken from.
#define WRITE_LIMIT_AT_ONCE 20

typedef struct {
    uint32_t used;
    uint32_t since; // when the period began at whose end one is given back
} write_limit_t;

// Take one.  False if there is none left.  `now` and `period` are in the same unit, and `now` may wrap around.
bool write_limit_take(write_limit_t* limit, uint32_t now, uint32_t period);

#endif /* WRITE_LIMIT_H_ */

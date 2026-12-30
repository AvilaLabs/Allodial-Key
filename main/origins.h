#ifndef ORIGINS_H_
#define ORIGINS_H_

// Where the seeds on this device come from (docs/DESIGN.md section 6).  It is told to the person and to the apps so that
// a seed that was on a computer once is not taken for one that never was.  It protects from a mistake and from nothing
// else, so whatever is missing or wrong here only makes it "not known".
// No device dependencies: built and checked on the host too.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ORIGIN_NOT_KNOWN 0
// (1 is for the apps: the seed was on a phone or computer)
#define ORIGIN_TYPED_IN 2
#define ORIGIN_MADE_HERE 3
#define ORIGIN_TYPED_BACK 16 // on top: all its words were typed in once more, from the paper

#define ORIGIN_ID_LEN 16
// 15 seeds and as many old ones
#define ORIGINS_MAX 30
#define ORIGINS_LEN(count) (2 + (size_t)(count) * (ORIGIN_ID_LEN + 1))
#define ORIGINS_LEN_MAX ORIGINS_LEN(ORIGINS_MAX)

typedef struct {
    uint8_t id[ORIGIN_ID_LEN]; // a hash of the seed as it is stored
    uint8_t value;
} origin_t;

typedef struct {
    origin_t at[ORIGINS_MAX];
    uint8_t count;
} origins_t;

bool origin_valid(uint8_t value);
// ORIGIN_NOT_KNOWN if the seed is not there
uint8_t origins_find(const origins_t* origins, const uint8_t* id);
// Add a seed, or change its value; the one that is there longest makes room.  A value that is not valid changes nothing.
void origins_put(origins_t* origins, const uint8_t* id, uint8_t value);

// As it is stored: 1, the number of seeds, and for each its id and value.  'out' has ORIGINS_LEN_MAX bytes
size_t origins_write(const origins_t* origins, uint8_t* out);
// False, with none in 'origins', for anything but what origins_write makes
bool origins_read(const uint8_t* bytes, size_t len, origins_t* origins);

#endif /* ORIGINS_H_ */

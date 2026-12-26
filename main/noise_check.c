#ifndef AMALGAMATED_BUILD
#include "noise_check.h"
#include "jade_assert.h"

// A dead or stuck noise source shows in its raw output, before it is mixed with anything.  What is looked for: a bit
// that is nearly always the same, and words that come again.  A false alarm is far rarer than one in 2^40.  A software
// generator in the place of the noise source would pass; tools/check_randomness.py looks for that in the built program.
bool noise_looks_right(const uint32_t* words, const size_t num)
{
    JADE_ASSERT(words && num == NOISE_WORDS);

    // Each bit is set in about half of the words: 512 of 1024, give or take 16 (one standard deviation)
    for (size_t bit = 0; bit < 32; ++bit) {
        size_t set = 0;
        for (size_t i = 0; i < num; ++i) {
            set += (words[i] >> bit) & 1;
        }
        if (set < num / 2 - 160 || set > num / 2 + 160) {
            return false;
        }
    }

    // Two of 1024 words are the same once in 8000 times, and four pairs once in 2^56
    size_t pairs = 0;
    for (size_t i = 0; i < num; ++i) {
        for (size_t j = i + 1; j < num; ++j) {
            pairs += words[i] == words[j];
        }
    }
    return pairs < 4;
}
#endif // AMALGAMATED_BUILD

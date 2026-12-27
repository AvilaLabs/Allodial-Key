#ifndef AMALGAMATED_BUILD
#include "write_limit.h"

bool write_limit_take(write_limit_t* limit, const uint32_t now, const uint32_t period)
{
    const uint32_t back = (now - limit->since) / period;
    if (back >= limit->used) {
        limit->used = 0;
        limit->since = now;
    } else {
        limit->used -= back;
        limit->since += back * period;
    }
    if (limit->used >= WRITE_LIMIT_AT_ONCE) {
        return false;
    }
    ++limit->used;
    return true;
}
#endif // AMALGAMATED_BUILD

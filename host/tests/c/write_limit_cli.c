// Asks for one more write at each time it reads, "NOW PERIOD" on a line, and says 1 or 0
#include "../../../main/write_limit.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    static write_limit_t limit;
    uint32_t now, period;
    while (scanf("%" SCNu32 " %" SCNu32, &now, &period) == 2) {
        printf("%d\n", write_limit_take(&limit, now, period));
    }
    return 0;
}

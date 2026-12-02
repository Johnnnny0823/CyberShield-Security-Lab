#include <stdlib.h>
#include <stdint.h>
#include <string.h>
int main(void) {
    uint32_t count = 0x40000001u, size = 4;
    if (count > SIZE_MAX / size || count > UINT32_MAX / size) return 2;   /* reject before multiplying */
    unsigned char *buf = calloc(count, size);
    if (!buf) return 1;
    memset(buf, 0, 8);
    free(buf);
    return 0;
}

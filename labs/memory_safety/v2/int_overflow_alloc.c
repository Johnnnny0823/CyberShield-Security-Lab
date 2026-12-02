/* CWE-190 -> CWE-122: count*size wraps in 32-bit arithmetic, the buffer is too small. */
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
int main(void) {
    uint32_t count = 0x40000001u, size = 4;           /* count*size wraps to 4 */
    uint32_t bytes = count * size;
    unsigned char *buf = malloc(bytes);
    if (!buf) return 1;
    memset(buf, 0, 8);                                  /* writes past the 4-byte allocation */
    free(buf);
    return 0;
}

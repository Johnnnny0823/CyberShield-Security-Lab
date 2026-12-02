#include <stdio.h>
#include <string.h>

/* Self-written synthetic C sample for read-only ELF hardening inspection. */
int main(int argc, char **argv) {
    char buf[32];
    if (argc > 1) {
        strcpy(buf, argv[1]);
        printf("Input: %s\n", buf);
    }
    return 0;
}

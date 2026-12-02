/* Self-written ELF analysis target. Built with different hardening flags by
 * scripts/elf_crosscheck.py. Never executed by the analyzer. */
#include <stdio.h>
#include <string.h>

static const char banner[] = "cybersc-elf-lab banner v2";

int copy_name(char *dst, const char *src) {
    char buf[32];
    strcpy(buf, src);            /* intentionally unchecked copy: target for analysis only */
    memcpy(dst, buf, sizeof buf);
    return (int)strlen(buf);
}

int main(int argc, char **argv) {
    char out[64];
    puts(banner);
    if (argc > 1) {
        printf("%d\n", copy_name(out, argv[1]));
    }
    return 0;
}

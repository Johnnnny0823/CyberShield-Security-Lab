#include <stdio.h>
static void fill(char *dst, size_t n, const char *src) { snprintf(dst, n, "%s", src); }
int main(void) { char buf[8]; fill(buf, sizeof buf, "0123456789abcdef"); printf("%s\n", buf); return 0; }

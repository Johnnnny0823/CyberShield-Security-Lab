/* CWE-121 stack buffer overflow: fixed 8-byte buffer, 16-byte input (benign constant). */
#include <string.h>
#include <stdio.h>
static void fill(char *dst, const char *src) { strcpy(dst, src); }
int main(void) { char buf[8]; fill(buf, "0123456789abcdef"); printf("%s\n", buf); return 0; }

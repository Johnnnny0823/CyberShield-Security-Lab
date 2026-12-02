/* CWE-122 heap overflow: off-by-one loop bound. */
#include <stdlib.h>
int main(void) { int n = 10; int *a = malloc(n * sizeof *a); for (int i = 0; i <= n; i++) a[i] = i; int s = a[0]; free(a); return s; }

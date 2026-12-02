#include <stdlib.h>
/* Ownership rule: the caller frees; the callee never does. */
static int process(char *p, int fail) { (void)p; return fail ? -1 : 0; }
int main(void) { char *p = malloc(16); process(p, 1); free(p); p = NULL; return 0; }

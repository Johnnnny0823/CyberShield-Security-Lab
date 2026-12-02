/* CWE-415 double free on an error path. */
#include <stdlib.h>
static int process(char *p, int fail) { if (fail) { free(p); return -1; } return 0; }
int main(void) { char *p = malloc(16); if (process(p, 1) < 0) { free(p); } return 0; }

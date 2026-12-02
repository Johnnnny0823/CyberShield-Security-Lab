#include <stdio.h>
#include <stdlib.h>

/* Self-written synthetic C program demonstrating Use-After-Free (CWE-416). */
typedef struct {
    int id;
} Session;

int main(void) {
    Session *s = (Session *)malloc(sizeof(Session));
    if (!s) return 1;
    s->id = 1001;
    free(s);
    /* Intentional Use-After-Free read */
    printf("Session id: %d\n", s->id);
    return 0;
}

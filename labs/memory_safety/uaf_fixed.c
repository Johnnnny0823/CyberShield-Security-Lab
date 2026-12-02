#include <stdio.h>
#include <stdlib.h>

/* Patched version: read before free and nullify pointer immediately after free. */
typedef struct {
    int id;
} Session;

int main(void) {
    Session *s = (Session *)malloc(sizeof(Session));
    if (!s) return 1;
    s->id = 1001;
    int saved_id = s->id;
    free(s);
    s = NULL;
    printf("Session id safely saved: %d\n", saved_id);
    return 0;
}

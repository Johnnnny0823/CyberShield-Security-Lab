#include <stdio.h>
#include <stdlib.h>

/* Self-written synthetic C program demonstrating heap out-of-bounds write (CWE-787). */
int main(void) {
    int *arr = (int *)malloc(4 * sizeof(int));
    if (!arr) return 1;
    /* Intentional OOB write at index 4 (valid indices: 0..3) */
    arr[4] = 42;
    printf("Done\n");
    free(arr);
    return 0;
}

#include <stdio.h>
#include <stdlib.h>

/* Patched version: bounds-checked write within allocated capacity. */
int main(void) {
    size_t count = 4;
    int *arr = (int *)malloc(count * sizeof(int));
    if (!arr) return 1;
    size_t idx = 3;
    if (idx < count) {
        arr[idx] = 42;
    }
    printf("Done safely: arr[%zu]=%d\n", idx, arr[idx]);
    free(arr);
    return 0;
}

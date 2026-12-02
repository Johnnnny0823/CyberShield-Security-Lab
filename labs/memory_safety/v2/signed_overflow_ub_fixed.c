#include <limits.h>
#include <stdio.h>
static int add_bonus(int score, int bonus, int *out) {
    if ((bonus > 0 && score > INT_MAX - bonus) || (bonus < 0 && score < INT_MIN - bonus)) return -1;
    *out = score + bonus; return 0;
}
int main(void) { volatile int s = INT_MAX; int r; if (add_bonus(s, 1, &r) != 0) { puts("rejected"); return 0; } printf("%d\n", r); return 0; }

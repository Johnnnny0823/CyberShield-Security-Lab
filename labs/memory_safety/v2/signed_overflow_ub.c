/* CWE-190 signed integer overflow: undefined behaviour in C. */
#include <limits.h>
#include <stdio.h>
static int add_bonus(int score, int bonus) { return score + bonus; }
int main(void) { volatile int s = INT_MAX; printf("%d\n", add_bonus(s, 1)); return 0; }

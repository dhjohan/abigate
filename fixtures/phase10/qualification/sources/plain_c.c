/* Qualification baseline: trivial C built at -O2 with the default architecture.
 *
 * Two external functions plus main, no libc symbol beyond the baseline that
 * every verified target provides, and no instruction above the default
 * x86-64-v1 codegen. Built statically so the artifact carries no DT_NEEDED and
 * no versioned import: the clean expectation is about the CPU axis only. */

#include <stdio.h>

int qualification_step(int value) { return value * 3 + 1; }

int qualification_total(int count) {
    int total = 0;
    for (int index = 0; index < count; index++) {
        total += qualification_step(index);
    }
    return total;
}

int main(void) {
    int total = qualification_total(8);
    printf("abigate qualification total=%d\n", total);
    return total == 113 ? 0 : 1;
}
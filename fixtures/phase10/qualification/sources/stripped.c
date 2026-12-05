/* Stripped, freestanding: after -s the symbol table is gone, so function
 * boundaries must come from .eh_frame FDEs — four external functions with real
 * stack frames, all baseline code, so a clean PASS on a v1 target proves
 * recovery rather than tolerance. */

#include <stddef.h>

int qualification_sink = 0;

int qualification_add(int left, int right) { return left + right; }

long qualification_scale(long value, int factor) { return value * factor; }

size_t qualification_length(const char *text) {
    size_t count = 0;
    while (text != 0 && text[count] != '\0') {
        ++count;
    }
    return count;
}

int qualification_wrap(int value) {
    return qualification_add(value, (int)qualification_scale(value, 3)) +
           (int)qualification_length("abigate");
}

__attribute__((noinline, used))
static int qualification_payload(void) {
    int total = 0;
    for (int index = 0; index < 32; ++index) {
        total += qualification_wrap(index);
    }
    return total;
}

/* _start exits without calling the payload so the recovered functions stay
 * ordinary (non-startup) code; the .eh_frame FDEs they carry are what this
 * fixture measures. */

__attribute__((naked, used)) void _start(void) {
    __asm__ volatile(
        "xor %rbp, %rbp\n\t"
        "and $-16, %rsp\n\t"
        "mov $60, %eax\n\t"
        "xor %edi, %edi\n\t"
        "syscall\n\t"
        "hlt\n\t"
    );
}
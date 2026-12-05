/* Stripped artifact: four external functions, linked and then stripped with -s.
 *
 * The symbol table is gone, so function recovery must come from .eh_frame FDEs.
 * The coverage.functions_recovered count is the evidence that recovery worked;
 * a stripped binary must not silently lose its function boundaries. */

#include <stddef.h>

extern int qualification_sink;

int qualification_add(int left, int right) { return left + right; }

long qualification_scale(long value, int factor) { return value * factor; }

size_t qualification_length(const char *text) {
    size_t count = 0;
    if (text == NULL) {
        return 0;
    }
    while (text[count] != '\0') {
        count++;
    }
    return count;
}

int qualification_wrap(int value) {
    return (value << 3) ^ (int)qualification_length("abigate");
}

int main(void) {
    int value = qualification_add(1, 2) + (int)qualification_scale(21, 2);
    qualification_sink = qualification_wrap(value);
    return 0;
}
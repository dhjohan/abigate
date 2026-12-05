/* musl artifacts: one source, built with musl-gcc statically (musl_static) and
 * dynamically (musl_dynamic).
 *
 * musl has no glibc symbol-version ABI, so no GLIBC_* symbol requirement may
 * ever appear for these artifacts, and the interpreter of the dynamic build
 * must be recognized as a musl loader (not a glibc one). */

#include <stdio.h>

int main(void) {
    puts("abigate qualification musl");
    return 0;
}
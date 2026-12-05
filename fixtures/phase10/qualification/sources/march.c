/* ISA-level code generator: one source, built at -march=x86-64-vN.
 *
 * Two things make the artifact genuinely consume the level it declares:
 *
 * 1. The -O2 loops are auto-vectorized at the level's vector width, and the
 *    popcount loop emits the `popcnt` instruction (an x86-64-v2 feature).
 * 2. `level_probe` uses explicit intrinsics for the level, selected by a
 *    -DQUALIFICATION_V<N> define that build.sh passes per build. Explicit
 *    intrinsics are used because GCC only *prefers* 512-bit vectors at v4
 *    (-mprefer-vector-width), and a fixture whose expectation depends on a
 *    vectorizer preference is not a gate.
 *
 * Built freestanding: only this translation unit is inside the scanned ELF,
 * which keeps the ISA expectation free of distro-library code, and _start
 * provides the entry point so the linker does not default it. */

#include <immintrin.h>
#include <stddef.h>

/* Defined here (not `extern`) so the single translation unit links. */
int qualification_sink = 0;

int qualification_accumulate(const int *restrict left, const int *restrict right,
                             int *restrict out, size_t count) {
    int total = 0;
    for (size_t index = 0; index < count; index++) {
        out[index] = left[index] + right[index];
        total += out[index];
    }
    return total;
}

unsigned qualification_popcount(const unsigned *restrict values, size_t count) {
    unsigned total = 0;
    for (size_t index = 0; index < count; index++) {
        total += (unsigned)__builtin_popcount(values[index]);
    }
    return total;
}

/* `noinline` keeps the level-specific body intact: without it GCC can inline
 * the helper into main and constant-fold the whole computation away, and a
 * fixture whose instructions can be folded to a scalar is not a gate. */

#if defined(QUALIFICATION_V2)
__attribute__((noinline))
static int level_probe(const int *restrict values, size_t count) {
    unsigned total = 0;
    for (size_t index = 0; index < count; index++) {
        total += _mm_popcnt_u32((unsigned)values[index]);
    }
    return (int)total;
}
#elif defined(QUALIFICATION_V3)
__attribute__((noinline))
static int level_probe(const int *restrict values, size_t count) {
    __m256i accumulator = _mm256_setzero_si256();
    size_t index = 0;
    for (; index + 8 <= count; index += 8) {
        accumulator = _mm256_add_epi32(
            accumulator, _mm256_loadu_si256((const __m256i *)(const void *)(values + index)));
    }
    __m128i lanes = _mm_add_epi32(
        _mm256_castsi256_si128(accumulator), _mm256_extracti128_si256(accumulator, 1));
    int scratch[4] __attribute__((aligned(16)));
    _mm_storeu_si128((__m128i *)(void *)scratch, lanes);
    return scratch[0] + scratch[1] + scratch[2] + scratch[3];
}
#elif defined(QUALIFICATION_V4)
__attribute__((noinline))
static int level_probe(const int *restrict values, size_t count) {
    __m512i accumulator = _mm512_setzero_si512();
    size_t index = 0;
    for (; index + 16 <= count; index += 16) {
        accumulator = _mm512_add_epi32(
            accumulator, _mm512_loadu_si512((const void *)(values + index)));
    }
    return _mm512_reduce_add_epi32(accumulator);
}
#else
__attribute__((noinline))
static int level_probe(const int *restrict values, size_t count) {
    int total = 0;
    for (size_t index = 0; index < count; index++) {
        total += values[index];
    }
    return total;
}
#endif

int main(void) {
    const size_t count = 64;
    int left[64];
    int right[64];
    int out[64];
    unsigned values[64];
    for (size_t index = 0; index < count; index++) {
        left[index] = (int)index;
        right[index] = (int)(index * 2);
        values[index] = (unsigned)(index * 7 + 3);
    }
    qualification_sink =
        qualification_accumulate(left, right, out, count) + (int)qualification_popcount(values, count)
        + level_probe(left, count);
    return 0;
}

/* _start exits without calling main: a direct entry-to-main call edge would
 * make the level-specific code startup-reachable, which changes the finding
 * class from the declared/unguarded facts under test to STARTUP. main and its
 * callees stay in the artifact as ordinary functions. */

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
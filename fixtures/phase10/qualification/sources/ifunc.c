/* IFUNC resolver selecting between a baseline and an AVX2 implementation.
 *
 * The loader picks the implementation through an indirect resolver, and abigate
 * cannot analyze that choice, so the artifact must report UNKNOWN_DISPATCH. It
 * must never emit SAFE_DISPATCHED: proving guarded execution is a later phase.
 * The AVX2 arm uses explicit intrinsics (plus the target attribute) so the
 * artifact verifiably carries avx2 instructions and the dispatch evaluation
 * actually applies. */

#include <immintrin.h>
#include <stddef.h>

static int implementation_base(int value) { return value + 1; }

__attribute__((target("avx2")))
static int implementation_avx2(int value) {
    int values[16] __attribute__((aligned(32)));
    for (int index = 0; index < 16; index++) {
        values[index] = value + index;
    }
    __m256i accumulator = _mm256_setzero_si256();
    for (int index = 0; index < 16; index += 8) {
        accumulator = _mm256_add_epi32(accumulator, _mm256_load_si256((const __m256i *)(const void *)(values + index)));
    }
    __m128i lanes = _mm_add_epi32(
        _mm256_castsi256_si128(accumulator), _mm256_extracti128_si256(accumulator, 1));
    int scratch[4] __attribute__((aligned(16)));
    _mm_store_si128((__m128i *)(void *)scratch, lanes);
    return scratch[0] + scratch[1] + scratch[2] + scratch[3];
}

static void *resolve_implementation(void) {
    if (__builtin_cpu_supports("avx2")) {
        return (void *)&implementation_avx2;
    }
    return (void *)&implementation_base;
}

int qualification_dispatch(int value) __attribute__((ifunc("resolve_implementation")));

int main(void) {
    return qualification_dispatch(41) > 0 ? 0 : 1;
}
/* Guarded dispatch: an AVX2 implementation selected at runtime through
 * __builtin_cpu_supports, in the target-attribute style.
 *
 * abigate must report the CPUID dispatch idiom as UNKNOWN_DISPATCH because it
 * cannot prove the guard is sound, and it must never emit SAFE_DISPATCHED for
 * this pattern. The AVX2 body uses explicit intrinsics (not just a vectorizer
 * preference) so the artifact verifiably carries avx2 instructions; it is only
 * reachable through the guard, but abigate does not prove reachability, so the
 * artifact may also be UNGUARDED_ISA — the expectation accepts either verdict
 * and forbids the over-claim. */

#include <immintrin.h>
#include <stddef.h>

__attribute__((target("avx2")))
static float sum_avx2(const float *restrict values, size_t count) {
    __m256 accumulator = _mm256_setzero_ps();
    size_t index = 0;
    for (; index + 8 <= count; index += 8) {
        accumulator = _mm256_add_ps(accumulator, _mm256_loadu_ps(values + index));
    }
    __m128 lanes = _mm_add_ps(
        _mm256_castps256_ps128(accumulator), _mm256_extractf128_ps(accumulator, 1));
    float scratch[4] __attribute__((aligned(16)));
    _mm_store_ps(scratch, lanes);
    return scratch[0] + scratch[1] + scratch[2] + scratch[3];
}

static float sum_base(const float *restrict values, size_t count) {
    float total = 0.0f;
    for (size_t index = 0; index < count; index++) {
        total += values[index];
    }
    return total;
}

float qualification_weighted_sum(const float *values, size_t count) {
    if (__builtin_cpu_supports("avx2")) {
        return sum_avx2(values, count) * 2.0f;
    }
    return sum_base(values, count) * 2.0f;
}

int main(void) {
    float values[16];
    for (int index = 0; index < 16; index++) {
        values[index] = (float)index;
    }
    return qualification_weighted_sum(values, 16) > 0.0f ? 0 : 1;
}
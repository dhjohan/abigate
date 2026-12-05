/* AVX2 inside a constructor.
 *
 * The instruction is reachable from .init_array, so an unsupported ISA there is
 * STARTUP_ISA_UNSUPPORTED (it runs before any runtime guard could matter), not
 * the softer UNGUARDED_ISA. The constructor is compiled with the avx2 target
 * attribute and uses explicit AVX2 intrinsics, so only this function carries
 * the higher level and its presence does not depend on the vectorizer. */

#include <immintrin.h>

static float qualification_startup_sink;

__attribute__((target("avx2")))
__attribute__((constructor))
static void warm_startup(void) {
    float values[16] __attribute__((aligned(32)));
    for (int index = 0; index < 16; index++) {
        values[index] = (float)index;
    }
    __m256 accumulator = _mm256_setzero_ps();
    for (int index = 0; index < 16; index += 8) {
        accumulator = _mm256_add_ps(accumulator, _mm256_load_ps(values + index));
    }
    __m128 lanes = _mm_add_ps(
        _mm256_castps256_ps128(accumulator), _mm256_extractf128_ps(accumulator, 1));
    float scratch[4] __attribute__((aligned(16)));
    _mm_store_ps(scratch, lanes);
    float total = 0.0f;
    for (int index = 0; index < 4; index++) {
        total += scratch[index] * 1.5f;
    }
    qualification_startup_sink = total;
}

int main(void) {
    return qualification_startup_sink >= 0.0f ? 0 : 1;
}
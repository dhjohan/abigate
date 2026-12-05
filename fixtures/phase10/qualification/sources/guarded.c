/* Guarded dispatch, freestanding: _start executes CPUID itself and records the
 * feature bits, so the artifact contains the dispatch idiom abigate must
 * report as UNKNOWN_DISPATCH (never as SAFE_DISPATCHED). __builtin_cpu_supports
 * cannot be used here: it compiles to a load of libgcc's __cpu_model, and the
 * CPUID instruction it implies would not exist in a freestanding artifact.
 *
 * The AVX2 body is selected only through the recorded CPUID bit; abigate does
 * not prove reachability, so the artifact may also be UNGUARDED_ISA — the
 * expectations accept either verdict and forbid the over-claim. */

#include <immintrin.h>
#include <stddef.h>

unsigned int qualification_cpu_model[2];

static float sum_avx2(const float *restrict values, size_t count);
static int qualification_payload(void);

/* _start executes CPUID (so the dispatch idiom is in the artifact) and then
 * exits without calling the payload: a direct entry-to-payload call edge would
 * make the guarded AVX2 body startup-reachable and mask the unguarded-vs-startup
 * classification under test. */

__attribute__((naked, used)) void _start(void) {
    __asm__ volatile(
        "xor %rbp, %rbp\n\t"
        "and $-16, %rsp\n\t"
        "mov $1, %eax\n\t"
        "xor %ecx, %ecx\n\t"
        "cpuid\n\t"
        "mov %eax, qualification_cpu_model(%rip)\n\t"
        "mov $7, %eax\n\t"
        "xor %ecx, %ecx\n\t"
        "cpuid\n\t"
        "mov %ebx, qualification_cpu_model+4(%rip)\n\t"
        "mov $60, %eax\n\t"
        "xor %edi, %edi\n\t"
        "syscall\n\t"
        "hlt\n\t"
    );
}

static int uses_avx2(void) {
    return (int)((qualification_cpu_model[1] >> 5) & 1u);
}

__attribute__((target("avx2"), noinline))
static float sum_avx2(const float *restrict values, size_t count) {
    __m256 accumulator = _mm256_setzero_ps();
    size_t index = 0;
    for (; index + 8 <= count; index += 8) {
        accumulator = _mm256_add_ps(
            accumulator, _mm256_loadu_ps(values + index));
    }
    __m128 lanes = _mm_add_ps(
        _mm256_castps256_ps128(accumulator),
        _mm256_extractf128_ps(accumulator, 1));
    float scratch[4] __attribute__((aligned(16)));
    _mm_store_ps(scratch, lanes);
    return scratch[0] + scratch[1] + scratch[2] + scratch[3];
}

__attribute__((noinline, used))
static int qualification_payload(void) {
    volatile float data[16];
    for (int index = 0; index < 16; ++index) {
        data[index] = (float)index * 0.5f;
    }
    if (uses_avx2()) {
        return (int)sum_avx2((const float *)data, 16) + 1;
    }
    float total = 0.0f;
    for (int index = 0; index < 16; ++index) {
        total += data[index];
    }
    return (int)total + 2;
}
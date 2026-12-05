/* Startup-reachable AVX2, freestanding: a constructor registered in .init_array
 * carries AVX2 instructions, so the requirement is startup-reachable (it runs
 * before any guard could matter). abigate must classify it as
 * STARTUP_ISA_UNSUPPORTED, not the softer UNGUARDED_ISA — that split is the
 * fact this fixture proves, and only freestanding keeps every other object's
 * startup code out of the artifact. */

#include <immintrin.h>

static volatile float qualification_startup_inputs[16];
static volatile float qualification_startup_sink;

__attribute__((constructor, target("avx2"), noinline, used))
static void warm_startup(void) {
    float scratch[4] __attribute__((aligned(16)));
    float total = 0.0f;
    for (int index = 0; index < 16; index += 8) {
        __m256 lanes = _mm256_loadu_ps(
            (const float *)(const void *)&qualification_startup_inputs[index]);
        lanes = _mm256_mul_ps(lanes, lanes);
        _mm256_storeu_ps(scratch, lanes);
        total += scratch[0] + scratch[1] + scratch[2] + scratch[3];
    }
    qualification_startup_sink = total;
}

__attribute__((noinline, used))
static int qualification_payload(void) {
    int total = 0;
    for (int index = 0; index < 16; ++index) {
        total += (int)qualification_startup_inputs[index] + index;
    }
    return total;
}

/* _start exits without calling the payload; the startup-reachable AVX2 code is
 * the .init_array constructor below, which is exactly what this fixture asserts
 * the STARTUP class about. */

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
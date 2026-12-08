/* Direct-branch dispatch guard in a NON-startup function: the release-blocking
 * companion to guarded.c. guarded.c keeps its CPUID idiom in _start, which
 * makes the guarded body startup-reachable and therefore unprovable; this
 * fixture puts the same canonical guard inside an ordinary function that _start
 * never calls, which is the shape Phase 12 can prove.
 *
 * The guard is written with explicit `cpuid`/`xgetbv` inline asm rather than
 * __builtin_cpu_supports: this artifact is freestanding, so libgcc's
 * __cpu_model does not exist, and global-memory dispatch is outside what abigate
 * analyzes. Everything around the guard - the bit tests, the branches, the
 * inlined AVX body, and the scalar fallback - is ordinary gcc output at -O2.
 *
 * The input is a static const array on purpose. An earlier revision built the
 * payload array at runtime, and gcc -O2 vectorized that initialization into
 * VEX-128 instructions that sit before the guard, which made the object
 * unprovable for a reason that has nothing to do with dispatch. The payload is
 * therefore read from immutable storage so the only feature-bearing
 * instructions in the function are the guarded ones.
 *
 * The AVX body is force-inlined into the guarded branch rather than kept in a
 * separate function, because a call would leave an unguarded AVX function
 * beside the guarded one and the guarded-only proof could not apply to the
 * whole object. */

#include <immintrin.h>
#include <stddef.h>

static const float qualification_input[16] = {
    0.0f,  0.5f,  1.0f,  1.5f,  2.0f,  2.5f,  3.0f,  3.5f,
    4.0f,  4.5f,  5.0f,  5.5f,  6.0f,  6.5f,  7.0f,  7.5f,
};

unsigned int qualification_dispatched_result;

static float sum_avx2(const float *restrict values, size_t count);
static unsigned int avx2_state_ready(void);
static void dispatched_payload(void);

/* _start only exits. It must not call the payload: a direct call edge would make
 * the dispatch startup-reachable and the guarded body unprovable again. */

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

/* The three predicates a real dispatcher checks, in the canonical order:
 * CPU capability, then OS state, then the feature bit itself. */

static inline unsigned int cpuid_leaf(
    unsigned int leaf,
    unsigned int subleaf,
    unsigned int register_index
) {
    unsigned int eax;
    unsigned int ebx;
    unsigned int ecx;
    unsigned int edx;
    __asm__ volatile(
        "cpuid"
        : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
        : "a"(leaf), "c"(subleaf));
    (void)ebx;
    (void)ecx;
    (void)edx;
    switch (register_index) {
        case 0: return eax;
        case 1: return ebx;
        case 2: return ecx;
        default: return edx;
    }
}

static inline unsigned int xcr0_low(void) {
    unsigned int eax;
    unsigned int edx;
    __asm__ volatile("xgetbv" : "=a"(eax), "=d"(edx) : "c"(0u));
    return eax;
}

static unsigned int avx2_state_ready(void) {
    if ((cpuid_leaf(1u, 0u, 2u) & 0x1800'0000u) != 0x1800'0000u) {
        return 0u;
    }
    if ((xcr0_low() & 0x6u) != 0x6u) {
        return 0u;
    }
    return (cpuid_leaf(7u, 0u, 1u) & 0x20u) != 0u;
}

__attribute__((always_inline, target("avx2")))
static inline float sum_avx2(const float *restrict values, size_t count) {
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
static void dispatched_payload(void) {
    if (avx2_state_ready()) {
        qualification_dispatched_result =
            (unsigned int)sum_avx2(qualification_input, 16) + 1u;
        return;
    }
    qualification_dispatched_result = 0u;
}
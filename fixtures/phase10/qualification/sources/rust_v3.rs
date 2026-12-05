// Rust artifact built with `-C target-cpu=x86-64-v3`.
//
// The arithmetic uses explicit AVX2 intrinsics as well as an auto-vectorized
// loop, so the binary *verifiably* needs v3 instructions: the intrinsics make
// that a property of the source and of the `-C target-cpu` flag, not of LLVM's
// vectorizer heuristics. Calling them without a `#[target_feature]` attribute is
// sound because the whole crate is compiled with `target-cpu=x86-64-v3`, which
// enables avx2 crate-wide (`cfg!(target_feature = "avx2")` is true here).
//
// That is the toolchain fact the expectations assert: FAIL on the v2-baseline
// RHEL 9 target, clean on cpu:x86-64-v3.

use std::arch::x86_64::{
    __m128i, __m256i, _mm256_add_epi32, _mm256_castsi256_si128, _mm256_extracti128_si256,
    _mm256_loadu_si256, _mm256_setzero_si256, _mm_add_epi32, _mm_storeu_si128,
};

#[inline(never)]
fn accumulate_avx2(left: &[i32], right: &[i32]) -> i32 {
    assert_eq!(left.len(), right.len());
    let mut accumulator = unsafe { _mm256_setzero_si256() };
    let mut index = 0usize;
    while index + 8 <= left.len() {
        let a = unsafe { _mm256_loadu_si256(left.as_ptr().add(index) as *const __m256i) };
        let b = unsafe { _mm256_loadu_si256(right.as_ptr().add(index) as *const __m256i) };
        accumulator = unsafe { _mm256_add_epi32(accumulator, _mm256_add_epi32(a, b)) };
        index += 8;
    }
    let lanes = unsafe {
        _mm_add_epi32(
            _mm256_castsi256_si128(accumulator),
            _mm256_extracti128_si256(accumulator, 1),
        )
    };
    let mut scratch = [0i32; 4];
    unsafe { _mm_storeu_si128(scratch.as_mut_ptr() as *mut __m128i, lanes) };
    scratch[0]
        .wrapping_add(scratch[1])
        .wrapping_add(scratch[2])
        .wrapping_add(scratch[3])
}

fn main() {
    const LANES: usize = 1024;
    let left: Vec<i32> = (0..LANES as i32).collect();
    let right: Vec<i32> = (0..LANES as i32).map(|value| value * 3 + 1).collect();
    let mut product = vec![0i32; LANES];
    for index in 0..LANES {
        product[index] = left[index]
            .wrapping_mul(right[index])
            .wrapping_add(index as i32);
    }
    let total: i32 = product.iter().copied().sum();
    let vector_total = accumulate_avx2(&left, &right);
    println!("abigate qualification rust total={total} vector={vector_total}");
}
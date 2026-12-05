// Rust artifact built with `-C target-cpu=x86-64-v3`.
//
// The arithmetic loop is auto-vectorized with AVX2 at that target CPU, so the
// binary needs v3 instructions even though every verified distro baseline in
// the dataset is v1 or v2. That is the toolchain fact the expectations assert:
// FAIL on the v2-baseline RHEL 9 target, clean on cpu:x86-64-v3.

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
    println!("abigate qualification rust total={total}");
}
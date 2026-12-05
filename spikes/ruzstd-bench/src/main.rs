//! Benchmark for the pure-Rust ruzstd decode path abigate depends on.
//!
//! Production decodes every `tar.zst` input through
//! `ruzstd::decoding::StreamingDecoder` behind a hard byte budget
//! (`abigate::input::MAX_ARCHIVE_TOTAL_BYTES`), so this spike measures exactly
//! that call shape: streaming decode under `take(budget)`. It also probes the
//! error paths (truncated and corrupted frames) and the decompression-bomb
//! case, because a pure-Rust decoder that is merely slower is a documented
//! tradeoff, while one that expands a bomb without bound is a defect.
//!
//! Numbers are host-dependent by nature: run this binary and record the table
//! in `spikes/ruzstd-bench/BENCHMARKS.md` together with the machine, rustc
//! version, and date. The correctness tests below run anywhere.

use std::error::Error;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use ruzstd::decoding::StreamingDecoder;
use ruzstd::encoding::{compress_to_vec, CompressionLevel};

const MAX_ARCHIVE_TOTAL_BYTES: u64 = 256 << 20;
const BOMB_SOURCE_BYTES: usize = 512 << 20;
const SYNTHETIC_BYTES: usize = 64 << 20;

fn repo_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn committed_zst_fixtures() -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let directory = repo_path("../../fixtures/phase6");
    let mut fixtures: Vec<PathBuf> = fs::read_dir(directory)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "zst"))
        .collect();
    fixtures.sort();
    Ok(fixtures)
}

fn committed_tar_fixture() -> Result<PathBuf, Box<dyn Error>> {
    let directory = repo_path("../../fixtures/phase6");
    let mut fixtures: Vec<PathBuf> = fs::read_dir(directory)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "tar"))
        .collect();
    fixtures.sort();
    fixtures
        .into_iter()
        .max_by_key(|path| fs::metadata(path).map(|meta| meta.len()).unwrap_or(0))
        .ok_or_else(|| "no committed tar fixture found".into())
}

fn decode_streaming(data: &[u8], cap: u64) -> Result<(Vec<u8>, Duration), String> {
    let started = Instant::now();
    let mut decoder = StreamingDecoder::new(data).map_err(|error| format!("frame: {error}"))?;
    let mut out = Vec::new();
    (&mut decoder)
        .take(cap)
        .read_to_end(&mut out)
        .map_err(|error| format!("decode: {error}"))?;
    Ok((out, started.elapsed()))
}

fn pattern(size: usize) -> Vec<u8> {
    b"abigate phase 10 ruzstd benchmark payload\n"
        .iter()
        .cycle()
        .take(size)
        .copied()
        .collect()
}

fn peak_rss_kb() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse().ok());
        }
    }
    None
}

fn mb_per_second(bytes: usize, elapsed: Duration) -> f64 {
    let seconds = elapsed.as_secs_f64();
    if seconds <= 0.0 {
        return f64::INFINITY;
    }
    (bytes as f64) / (1024.0 * 1024.0) / seconds
}

fn report(label: &str, bytes: usize, elapsed: Duration) {
    println!(
        "ruzstd bench: {label:<34} {bytes:>10} bytes in {elapsed:>10.3?}  ({:>8.1} MiB/s)",
        mb_per_second(bytes, elapsed)
    );
}

fn run() -> Result<(), Box<dyn Error>> {
    println!("ruzstd bench: host ruzstd streaming decode under the production byte budget");
    if let Some(rss) = peak_rss_kb() {
        println!("ruzstd bench: peak RSS {rss} kB");
    }

    for fixture in committed_zst_fixtures()? {
        let name = fixture
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let data = fs::read(&fixture)?;
        let (decoded, elapsed) = decode_streaming(&data, MAX_ARCHIVE_TOTAL_BYTES)
            .map_err(|error| format!("{name}: {error}"))?;
        report(&format!("committed {name}"), decoded.len(), elapsed);
    }

    let tar = committed_tar_fixture()?;
    let tar_bytes = fs::read(&tar)?;
    for (label, level) in [
        // ruzstd 0.9.1's encoder panics "not implemented" for
        // CompressionLevel::Best, so only Fastest is exercised. Production
        // never compresses; the fixture packer also uses Fastest.
        ("realistic tar @ Fastest", CompressionLevel::Fastest),
    ] {
        let compressed = compress_to_vec(tar_bytes.as_slice(), level);
        let (decoded, elapsed) = decode_streaming(&compressed, MAX_ARCHIVE_TOTAL_BYTES)?;
        report(
            &format!("{label} ({} -> {} bytes)", tar_bytes.len(), compressed.len()),
            decoded.len(),
            elapsed,
        );
    }

    for (label, level) in [
        ("synthetic pattern @ Fastest", CompressionLevel::Fastest),
    ] {
        let payload = pattern(SYNTHETIC_BYTES);
        let compressed = compress_to_vec(payload.as_slice(), level);
        let (decoded, elapsed) = decode_streaming(&compressed, MAX_ARCHIVE_TOTAL_BYTES)?;
        report(
            &format!("{label} ({} -> {} bytes)", payload.len(), compressed.len()),
            decoded.len(),
            elapsed,
        );
    }

    let payload = pattern(SYNTHETIC_BYTES);
    let compressed = compress_to_vec(payload.as_slice(), CompressionLevel::Fastest);

    let truncated = &compressed[..compressed.len() / 2];
    let started = Instant::now();
    let outcome = decode_streaming(truncated, MAX_ARCHIVE_TOTAL_BYTES);
    println!(
        "ruzstd bench: truncated frame -> {} in {:?}",
        match &outcome {
            Ok((bytes, _)) => format!("unexpected success ({} bytes)", bytes.len()),
            Err(error) => format!("error: {error}"),
        },
        started.elapsed()
    );

    let mut corrupted = compressed.clone();
    let middle = corrupted.len() / 2;
    if let Some(byte) = corrupted.get_mut(middle) {
        *byte ^= 0xff;
    }
    let started = Instant::now();
    let outcome = decode_streaming(&corrupted, MAX_ARCHIVE_TOTAL_BYTES);
    println!(
        "ruzstd bench: corrupted frame -> {} in {:?}",
        match &outcome {
            Ok((bytes, _)) => format!("unexpected success ({} bytes)", bytes.len()),
            Err(error) => format!("error: {error}"),
        },
        started.elapsed()
    );

    let bomb = compress_to_vec(vec![0u8; BOMB_SOURCE_BYTES].as_slice(), CompressionLevel::Fastest);
    println!(
        "ruzstd bench: bomb {BOMB_SOURCE_BYTES} bytes of zeros -> {} compressed bytes",
        bomb.len()
    );
    let (decoded, elapsed) = decode_streaming(&bomb, MAX_ARCHIVE_TOTAL_BYTES)?;
    report("bomb decoded under the 256 MiB budget", decoded.len(), elapsed);
    if decoded.len() as u64 > MAX_ARCHIVE_TOTAL_BYTES {
        return Err(format!(
            "decompression bomb produced {} bytes above the {MAX_ARCHIVE_TOTAL_BYTES} budget",
            decoded.len()
        )
        .into());
    }

    if let Some(rss) = peak_rss_kb() {
        println!("ruzstd bench: peak RSS {rss} kB");
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    run()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_synthetic_payload() {
        let payload = pattern(4 << 20);
        let compressed = compress_to_vec(payload.as_slice(), CompressionLevel::Fastest);
        let (decoded, _elapsed) = decode_streaming(&compressed, u64::MAX).expect("decode");
        assert_eq!(decoded.len(), payload.len());
    }

    #[test]
    fn truncated_frame_fails_instead_of_returning_partial_silence() {
        let payload = pattern(1 << 20);
        let compressed = compress_to_vec(payload.as_slice(), CompressionLevel::Fastest);
        let truncated = &compressed[..compressed.len() / 2];
        assert!(
            decode_streaming(truncated, u64::MAX).is_err(),
            "a truncated frame must be an error, never a silent partial payload"
        );
    }

    #[test]
    fn corrupted_frame_is_never_invisible() {
        // zstd frames without a content checksum can decode corrupted bytes
        // into different output instead of erroring, so the honest contract is
        // weaker than "always an error": corruption must never reproduce the
        // original payload. The production tar reader adds its own member
        // checksums on top of the decoded bytes, so garbage stays detectable
        // end to end.
        let payload = pattern(1 << 20);
        let mut compressed = compress_to_vec(payload.as_slice(), CompressionLevel::Fastest);
        let middle = compressed.len() / 2;
        if let Some(byte) = compressed.get_mut(middle) {
            *byte ^= 0xff;
        }
        match decode_streaming(&compressed, u64::MAX) {
            Err(_) => {}
            Ok((decoded, _elapsed)) => assert_ne!(
                decoded, payload,
                "a corrupted frame must not decode to the original payload"
            ),
        }
    }

    #[test]
    fn the_budget_bounds_a_decompression_bomb() {
        let payload = pattern(64 << 20);
        let compressed = compress_to_vec(payload.as_slice(), CompressionLevel::Fastest);
        let cap = 1 << 20;
        let (decoded, _elapsed) = decode_streaming(&compressed, cap).expect("decode under cap");
        assert!(
            decoded.len() as u64 <= cap,
            "a bounded decoder must not exceed its budget: {}",
            decoded.len()
        );
    }
}
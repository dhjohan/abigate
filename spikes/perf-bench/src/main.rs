//! Std-only performance harness for the abigate analysis pipeline.
//!
//! Measures in-process `analyze` + `evaluate` over the committed fixture corpus
//! (the same bytes every phase suite uses), so a performance regression shows
//! up as a median-time change rather than as a slow CI job. Wall-clock
//! assertions on shared runners are flaky, so this harness is a manual and
//! nightly tool: it records a baseline (`--write-baseline`) and compares
//! against it with a tolerance, rather than gating every PR.
//!
//! It also measures the Phase 10 wall-clock deadline's checkpoint overhead by
//! timing the same corpus with the deadline disabled and enabled, because an
//! outer net that costs real time would need a different design.
//!
//! The baseline is a plain TSV (`median_us<TAB>case name`) so the harness and
//! its recorded numbers stay dependency-free.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use abigate::analyze;
use abigate::deadline::Deadline;
use abigate::evaluate;
use abigate::input;
use abigate::targets::Dataset;

const TOLERANCE: f64 = 1.5;
const REPETITIONS: usize = 20;

fn repo_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn corpus() -> Result<Vec<(String, PathBuf)>, Box<dyn Error>> {
    let root = repo_path("../../fixtures");
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for phase in fs::read_dir(&root)? {
        let phase = phase?.path();
        if !phase.is_dir() {
            continue;
        }
        let phase_name = phase
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        for entry in fs::read_dir(&phase)? {
            let path = entry?.path();
            if !path.is_file() {
                continue;
            }
            let extension = path
                .extension()
                .map(|extension| extension.to_string_lossy().into_owned())
                .unwrap_or_default();
            if matches!(
                extension.as_str(),
                "elf" | "tar" | "gz" | "zst" | "whl" | "bin"
            ) {
                let name = format!(
                    "{}/{}",
                    phase_name,
                    path.file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .unwrap_or_default()
                );
                entries.push((name, path));
            }
        }
    }
    entries.sort();
    Ok(entries)
}

fn median(values: &[Duration]) -> Duration {
    let mut sorted: Vec<Duration> = values.to_vec();
    sorted.sort();
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    sorted.get(sorted.len() / 2).copied().unwrap_or(Duration::ZERO)
}

struct Timings {
    disabled: BTreeMap<String, Duration>,
    enabled: BTreeMap<String, Duration>,
}

fn time_case(
    path: &std::path::Path,
    dataset: &Dataset,
    deadline: Deadline,
) -> Result<Duration, Box<dyn Error>> {
    let (bytes, format) = input::read_input(path)?;
    let started = Instant::now();
    // Deliberately malformed corpus members are timed through their controlled
    // error path: the exit-2 diagnostic cost is part of the pipeline's cost.
    let Ok(artifact) = analyze::analyze(path, &bytes, format, deadline) else {
        return Ok(started.elapsed());
    };
    let profiles = dataset.resolve_targets(&["rhel8".to_string()], None)?;
    let _ = evaluate::evaluate(
        &dataset,
        &profiles,
        std::slice::from_ref(&artifact),
        &evaluate::Policy {
            require_static: false,
            waivers: Vec::new(),
            acknowledgments: Vec::new(),
        },
    )?;
    Ok(started.elapsed())
}

fn measure() -> Result<Timings, Box<dyn Error>> {
    let dataset = Dataset::embedded()?;
    let mut disabled = BTreeMap::new();
    let mut enabled = BTreeMap::new();
    for (name, path) in corpus()? {
        let mut disabled_samples = Vec::with_capacity(REPETITIONS);
        let mut enabled_samples = Vec::with_capacity(REPETITIONS);
        for _ in 0..REPETITIONS {
            disabled_samples.push(time_case(&path, &dataset, Deadline::disabled())?);
            enabled_samples.push(time_case(&path, &dataset, Deadline::from_seconds(60))?);
        }
        disabled.insert(name.clone(), median(&disabled_samples));
        enabled.insert(name, median(&enabled_samples));
    }
    Ok(Timings { disabled, enabled })
}

fn write_baseline(timings: &Timings) -> Result<(), Box<dyn Error>> {
    let path = repo_path("baseline.tsv");
    let mut text = String::new();
    for (name, duration) in &timings.disabled {
        text.push_str(&format!("{}\t{}\n", duration.as_micros(), name));
    }
    fs::write(&path, text)?;
    println!("perf bench: baseline written to {}", path.display());
    Ok(())
}

fn load_baseline() -> Result<BTreeMap<String, u64>, Box<dyn Error>> {
    let path = repo_path("baseline.tsv");
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let text = fs::read_to_string(path)?;
    let mut baseline = BTreeMap::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let Some((micros, name)) = line.split_once('\t') else {
            continue;
        };
        if let Ok(value) = micros.trim().parse::<u64>() {
            baseline.insert(name.to_string(), value);
        }
    }
    Ok(baseline)
}

fn compare(timings: &Timings, baseline: &BTreeMap<String, u64>) -> i32 {
    let mut regressions = Vec::new();
    for (name, duration) in &timings.disabled {
        let Some(expected) = baseline.get(name) else {
            continue;
        };
        let actual = duration.as_micros() as u64;
        if *expected > 0 && actual as f64 > *expected as f64 * TOLERANCE {
            regressions.push(format!(
                "{name}: {actual}us exceeds {expected}us by more than {TOLERANCE}x"
            ));
        }
    }
    if regressions.is_empty() {
        println!(
            "perf bench: {} cases within {TOLERANCE}x of the baseline",
            timings.disabled.len()
        );
        return 0;
    }
    println!("perf bench: regression beyond the tolerance:");
    for regression in &regressions {
        println!("  {regression}");
    }
    1
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    let write = args.iter().any(|arg| arg == "--write-baseline");

    let timings = measure()?;
    let mut total_disabled = Duration::ZERO;
    for (name, duration) in &timings.disabled {
        total_disabled += *duration;
        println!("perf bench: {name:<48} {duration:>12?}");
    }
    println!("perf bench: corpus total (median per case)       {total_disabled:>12?}");

    let mut total_enabled = Duration::ZERO;
    for duration in timings.enabled.values() {
        total_enabled += *duration;
    }
    println!("perf bench: corpus total with the 60s deadline   {total_enabled:>12?}");

    // The deadline's checkpoint cost is reported as the median per-case ratio,
    // not the ratio of totals: one deliberate bomb fixture dominates the
    // corpus total, and its run-to-run variance would swamp the signal.
    let mut ratios: Vec<f64> = timings
        .disabled
        .iter()
        .filter_map(|(name, disabled)| {
            let enabled = timings.enabled.get(name)?;
            if disabled.is_zero() {
                return None;
            }
            Some(enabled.as_secs_f64() / disabled.as_secs_f64())
        })
        .collect();
    ratios.sort_by(|left, right| left.total_cmp(right));
    let median_ratio = ratios.get(ratios.len() / 2).copied().unwrap_or(0.0);
    println!(
        "perf bench: deadline checkpoint overhead (median per-case ratio) {:.2}% over {} cases",
        (median_ratio - 1.0) * 100.0,
        ratios.len()
    );

    if write {
        write_baseline(&timings)?;
        return Ok(());
    }

    let baseline = load_baseline()?;
    if baseline.is_empty() {
        println!("perf bench: no baseline recorded; run with --write-baseline first");
        return Ok(());
    }
    std::process::exit(compare(&timings, &baseline));
}
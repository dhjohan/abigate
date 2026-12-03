use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::analyze;
use crate::error::{AppError, Result};
use crate::evaluate;
use crate::input;
use crate::model::{ArtifactSummary, PolicyEcho, Report};
use crate::report;
use crate::targets::Dataset;

#[derive(Debug, Parser)]
#[command(
    name = "abigate",
    version,
    about = "Static pre-release compatibility gate for Linux artifacts"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Check one or more release artifacts against explicit targets.
    Check(CheckArgs),
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum OutputFormat {
    Human,
    Json,
}

#[derive(Debug, Args)]
struct CheckArgs {
    /// Artifact path(s): raw ELF, archives, wheels, or container images.
    #[arg(required = true)]
    artifacts: Vec<PathBuf>,

    /// Target IDs or aliases, comma-separated or repeated.
    #[arg(long = "target", value_delimiter = ',', required = true)]
    targets: Vec<String>,

    /// Override the CPU baseline for OS targets only, e.g. x86-64-v3.
    /// CPU-only targets keep the baseline named in their target ID.
    #[arg(long = "cpu")]
    cpu: Option<String>,

    /// Output format for stdout.
    #[arg(long = "format", value_enum, default_value = "human")]
    format: OutputFormat,

    /// Also write the JSON report to this path.
    #[arg(long = "json")]
    json: Option<PathBuf>,

    /// Allow INCOMPLETE analysis to exit 0 instead of 2.
    #[arg(long = "allow-incomplete")]
    allow_incomplete: bool,

    /// Fail artifacts that are dynamically linked (`PT_INTERP` or `DT_NEEDED`).
    #[arg(long = "require-static")]
    require_static: bool,
}

#[must_use]
pub fn run() -> i32 {
    let args = std::env::args().collect::<Vec<_>>();
    run_with(args)
}

pub fn run_with<I>(args: I) -> i32
where
    I: IntoIterator<Item = String>,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) => {
            let code = error.exit_code();
            let _ = error.print();
            return code;
        }
    };
    match run_command(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{error}");
            error.exit_code()
        }
    }
}

fn run_command(cli: Cli) -> Result<i32> {
    match cli.command {
        Commands::Check(args) => run_check(&args),
    }
}

fn run_check(args: &CheckArgs) -> Result<i32> {
    let dataset = Dataset::embedded()?;
    let profiles = dataset.resolve_targets(&args.targets, args.cpu.as_deref())?;

    for artifact in &args.artifacts {
        if !artifact.exists() {
            return Err(AppError::Input(format!(
                "artifact does not exist: {}",
                artifact.display()
            )));
        }
        if artifact.is_dir() {
            return Err(AppError::Input(format!(
                "artifact directories are not supported yet: {}",
                artifact.display()
            )));
        }
    }

    let mut analyzed = Vec::with_capacity(args.artifacts.len());
    let mut artifacts = Vec::with_capacity(args.artifacts.len());
    for path in &args.artifacts {
        let (bytes, format) = input::read_input(path)?;
        let artifact = analyze::analyze(path, &bytes, format)?;
        artifacts.push(ArtifactSummary {
            logical_path: artifact.path.clone(),
            source: artifact.path.clone(),
            format: artifact.format.to_string(),
            size_bytes: bytes.len() as u64,
        });
        for object in &artifact.objects {
            if object.object_path == artifact.path {
                continue;
            }
            artifacts.push(ArtifactSummary {
                logical_path: object.object_path.clone(),
                source: artifact.path.clone(),
                format: "raw-elf".to_string(),
                size_bytes: object.size_bytes,
            });
        }
        analyzed.push(artifact);
    }

    let evaluation = evaluate::evaluate(
        dataset,
        &profiles,
        &analyzed,
        evaluate::Policy {
            require_static: args.require_static,
        },
    )?;
    let report = Report::new(
        dataset.dataset_version.clone(),
        PolicyEcho {
            path: None,
            allow_incomplete: args.allow_incomplete,
            require_static: args.require_static,
        },
        evaluation.targets,
        artifacts,
        evaluation.findings,
        evaluation.coverage,
    );

    emit(&report, args.format, args.json.as_deref())?;
    Ok(report.exit_code(args.allow_incomplete))
}

fn emit(report: &Report, format: OutputFormat, json_path: Option<&Path>) -> Result<()> {
    match format {
        OutputFormat::Json => {
            println!("{}", report.to_json()?);
        }
        OutputFormat::Human => {
            print!("{}", report::render_human(report));
        }
    }
    if let Some(path) = json_path {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, report.to_json()?)?;
    }
    Ok(())
}

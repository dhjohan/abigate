use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::analyze;
use crate::error::{AppError, Result};
use crate::evaluate;
use crate::input;
use crate::inspect;
use crate::model::{AcknowledgmentEcho, ArtifactSummary, PolicyEcho, Report, WaiverEcho};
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

    /// Inspect what an artifact requires, with no target and no verdict.
    Inspect(InspectArgs),

    /// Internal: print the parsed policy structure as canonical JSON.
    /// Used by the TOML parity gate; not part of the public contract.
    #[command(hide = true, name = "__policy-dump")]
    InternalPolicyDump(InternalPolicyDumpArgs),
}

#[derive(Debug, Args)]
struct InspectArgs {
    /// Artifact path(s): raw ELF, archives, wheels, or container images.
    #[arg(required = true)]
    artifacts: Vec<PathBuf>,

    /// Output format for stdout. Defaults to human.
    #[arg(long = "format", value_enum)]
    format: Option<OutputFormat>,

    /// Also write the inspection JSON to this path.
    #[arg(long = "json")]
    json: Option<PathBuf>,

    /// Wall-clock analysis budget in seconds (0-3600, default 60).
    #[arg(long = "deadline-seconds")]
    deadline_seconds: Option<u64>,
}

#[derive(Debug, Args)]
struct InternalPolicyDumpArgs {
    /// Policy file to parse and dump.
    #[arg(required = true)]
    path: std::path::PathBuf,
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

    /// Target IDs or aliases, comma-separated or repeated. `all` expands to
    /// every verified OS target and CPU baseline; provisional profiles are
    /// excluded. Optional only when `.abigate.toml` (or `--policy`) supplies
    /// defaults.
    #[arg(long = "target", value_delimiter = ',')]
    targets: Vec<String>,

    /// Override the CPU baseline for OS targets only, e.g. x86-64-v3.
    /// CPU-only targets keep the baseline named in their target ID.
    #[arg(long = "cpu")]
    cpu: Option<String>,

    /// Output format for stdout. Defaults to human, or the policy default.
    #[arg(long = "format", value_enum)]
    format: Option<OutputFormat>,

    /// Also write the JSON report to this path.
    #[arg(long = "json")]
    json: Option<PathBuf>,

    /// Also write a SARIF 2.1.0 report to this path.
    #[arg(long = "sarif")]
    sarif: Option<PathBuf>,

    /// Also write a self-contained HTML report to this path.
    #[arg(long = "html")]
    html: Option<PathBuf>,

    /// Allow INCOMPLETE analysis to exit 0 instead of 2.
    #[arg(long = "allow-incomplete")]
    allow_incomplete: bool,

    /// Fail artifacts that are dynamically linked (`PT_INTERP` or `DT_NEEDED`).
    #[arg(long = "require-static")]
    require_static: bool,

    /// Load this policy file instead of auto-discovering `.abigate.toml`.
    #[arg(long = "policy")]
    policy: Option<PathBuf>,

    /// Ignore any `.abigate.toml`; never combined with `--policy`.
    #[arg(long = "no-policy")]
    no_policy: bool,

    /// Exit 2 when a policy waiver or acknowledgment matches no finding.
    #[arg(long = "strict-waivers")]
    strict_waivers: bool,

    /// Wall-clock analysis budget in seconds (0-3600, default 60). The budget
    /// is an outer net: deterministic caps stay authoritative for output, and
    /// exceeding it produces `RESOURCE_LIMIT` and `INCOMPLETE`, never a
    /// partial pass.
    #[arg(long = "deadline-seconds")]
    deadline_seconds: Option<u64>,
}

fn deadline_for(seconds: Option<u64>) -> Result<crate::deadline::Deadline> {
    let seconds = seconds.unwrap_or(crate::deadline::DEFAULT_ANALYSIS_DEADLINE_SECONDS);
    if seconds > crate::deadline::MAX_ANALYSIS_DEADLINE_SECONDS {
        return Err(AppError::Config(format!(
            "--deadline-seconds must be between 0 and {max} (got {seconds})",
            max = crate::deadline::MAX_ANALYSIS_DEADLINE_SECONDS
        )));
    }
    Ok(crate::deadline::Deadline::from_seconds(seconds))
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
            emit_diagnostic(&format!("{error}\n"));
            error.exit_code()
        }
    }
}

fn run_command(cli: Cli) -> Result<i32> {
    match cli.command {
        Commands::Check(args) => run_check(&args),
        Commands::Inspect(args) => run_inspect(&args),
        Commands::InternalPolicyDump(args) => {
            let policy = crate::policy::PolicyFile::load(&args.path)?;
            let text = serde_json::to_string_pretty(&policy.to_json_value())?;
            write_stdout(&format!("{text}\n"))?;
            Ok(0)
        }
    }
}

fn run_check(args: &CheckArgs) -> Result<i32> {
    let dataset = Dataset::embedded()?;
    let policy = load_policy(args)?;
    let requested_targets = if args.targets.is_empty() {
        policy
            .as_ref()
            .map(|policy| policy.defaults.targets.clone())
            .unwrap_or_default()
    } else {
        args.targets.clone()
    };
    if requested_targets.is_empty() {
        return Err(AppError::Config(
            "no targets given: pass --target <target...> (e.g. --target all for every \
             verified OS target and CPU baseline, or --target rhel8), or run \
             `abigate inspect <artifact>` to see what the artifact requires first"
                .to_string(),
        ));
    }
    let profiles = dataset.resolve_targets(&requested_targets, args.cpu.as_deref())?;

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
    let deadline = deadline_for(args.deadline_seconds)?;
    for path in &args.artifacts {
        let (bytes, format) = input::read_input(path)?;
        let artifact = analyze::analyze(path, &bytes, format, deadline)?;
        artifacts.push(ArtifactSummary {
            logical_path: artifact.path.clone(),
            source: artifact.path.clone(),
            format: artifact.format.to_string(),
            size_bytes: bytes.len() as u64,
        });
        for object in &artifact.objects {
            if artifact.format == "raw-elf" {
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

    // CLI flags replace policy defaults for targets and format, and add to
    // policy opt-ins (allow_incomplete, require_static).
    let allow_incomplete = args.allow_incomplete
        || policy
            .as_ref()
            .is_some_and(|policy| policy.defaults.allow_incomplete);
    let require_static = args.require_static
        || policy
            .as_ref()
            .is_some_and(|policy| policy.defaults.require_static);
    let format = args
        .format
        .or_else(|| {
            policy
                .as_ref()
                .and_then(|policy| policy.defaults.format.as_deref())
                .map(|format| match format {
                    "json" => OutputFormat::Json,
                    _ => OutputFormat::Human,
                })
        })
        .unwrap_or(OutputFormat::Human);

    let evaluation = evaluate::evaluate(
        dataset,
        &profiles,
        &analyzed,
        &evaluate::Policy {
            require_static,
            waivers: policy
                .as_ref()
                .map(|policy| policy.waivers.clone())
                .unwrap_or_default(),
            acknowledgments: policy
                .as_ref()
                .map(|policy| policy.acknowledgments.clone())
                .unwrap_or_default(),
        },
    )?;
    if args.strict_waivers {
        let mut unused = evaluation.policy_usage.unused_waivers.clone();
        unused.extend(evaluation.policy_usage.unused_acknowledgments.clone());
        if !unused.is_empty() {
            return Err(AppError::Config(format!(
                "policy entries matched no finding (strict waivers): {}",
                unused.join(", ")
            )));
        }
    }
    let report = Report::new(
        dataset.dataset_version.clone(),
        PolicyEcho {
            path: policy.as_ref().map(|policy| policy.path.clone()),
            sha256: policy.as_ref().map(|policy| policy.sha256.clone()),
            allow_incomplete,
            require_static,
            waivers: WaiverEcho {
                total: evaluation.policy_usage.waivers_total,
                applied: evaluation.policy_usage.waivers_applied,
                unused: evaluation.policy_usage.unused_waivers.clone(),
            },
            acknowledgments: AcknowledgmentEcho {
                total: evaluation.policy_usage.acknowledgments_total,
                applied: evaluation.policy_usage.acknowledgments_applied,
                unused: evaluation.policy_usage.unused_acknowledgments.clone(),
            },
        },
        evaluation.targets,
        artifacts,
        evaluation.findings,
        evaluation.coverage,
    );

    emit(
        &report,
        format,
        ReportOutputs {
            json: args.json.as_deref(),
            sarif: args.sarif.as_deref(),
            html: args.html.as_deref(),
        },
    )?;
    Ok(report.exit_code(allow_incomplete))
}

/// Target-free inspection. Analysis only: no targets, no policy, no verdict.
/// The exit code is 0 unless the input itself is malformed, which is a
/// controlled exit-2 error - `inspect` cannot fail a gate, because a gate is
/// `check`'s contract and this command deliberately reports requirements
/// instead of verdicts.
fn run_inspect(args: &InspectArgs) -> Result<i32> {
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
    let deadline = deadline_for(args.deadline_seconds)?;
    let format = args.format.unwrap_or(OutputFormat::Human);
    let mut artifacts = Vec::with_capacity(args.artifacts.len());
    for path in &args.artifacts {
        let (bytes, input_format) = input::read_input(path)?;
        let analyzed = analyze::analyze(path, &bytes, input_format, deadline)?;
        artifacts.push(inspect::inspect(&analyzed));
    }
    let inspection = crate::inspect::Inspection {
        schema_version: crate::inspect::INSPECTION_SCHEMA_VERSION.to_string(),
        tool_version: crate::model::TOOL_VERSION.to_string(),
        artifacts,
    };
    let stdout_text = match format {
        OutputFormat::Json => serde_json::to_string_pretty(&inspection)? + "\n",
        OutputFormat::Human => inspect::render_human(&inspection),
    };
    write_stdout(&stdout_text)?;
    if let Some(path) = args.json.as_deref() {
        write_report_file(path, &(serde_json::to_string_pretty(&inspection)? + "\n"))?;
    }
    Ok(0)
}

/// Side-channel report paths. Each is optional and independent; writing one
/// never changes stdout or the verdict.
#[derive(Clone, Copy)]
struct ReportOutputs<'a> {
    json: Option<&'a Path>,
    sarif: Option<&'a Path>,
    html: Option<&'a Path>,
}

/// Load the policy for this invocation, or none. `--policy` replaces
/// auto-discovery; `--no-policy` disables it; combining the two is an error.
/// Auto-discovery looks only in the current working directory, and a
/// discovered but malformed file is a controlled error rather than being
/// silently ignored.
fn load_policy(args: &CheckArgs) -> Result<Option<crate::policy::PolicyFile>> {
    match (args.no_policy, args.policy.as_deref()) {
        (true, Some(_)) => Err(AppError::Config(
            "--no-policy cannot be combined with --policy".to_string(),
        )),
        (true, None) => Ok(None),
        (false, Some(path)) => crate::policy::PolicyFile::load(path).map(Some),
        (false, None) => {
            crate::policy::PolicyFile::load_if_present(Path::new(crate::policy::POLICY_FILE_NAME))
        }
    }
}

fn emit_diagnostic(message: &str) {
    let mut stderr = std::io::stderr().lock();
    let _ = stderr.write_all(message.as_bytes());
    let _ = stderr.flush();
}

fn write_stdout(text: &str) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(text.as_bytes())?;
    stdout.flush()?;
    Ok(())
}

fn emit(report: &Report, format: OutputFormat, outputs: ReportOutputs<'_>) -> Result<()> {
    let stdout_text = match format {
        OutputFormat::Json => report.to_json()?,
        OutputFormat::Human => report::render_human(report),
    };
    write_stdout(&stdout_text)?;
    if let Some(path) = outputs.json {
        write_report_file(path, &report.to_json()?)?;
    }
    if let Some(path) = outputs.sarif {
        write_report_file(
            path,
            &serde_json::to_string_pretty(&crate::sarif::to_sarif(report))?,
        )?;
    }
    if let Some(path) = outputs.html {
        write_report_file(path, &crate::html::to_html(report))?;
    }
    Ok(())
}

/// Write a machine-readable report to a side-channel path, creating parent
/// directories the same way `--json` always has. A failure is a controlled
/// exit-2 error, never a silently missing file.
fn write_report_file(path: &Path, contents: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, contents)?;
    Ok(())
}

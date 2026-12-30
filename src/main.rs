use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use colored::Colorize;
use indicatif::{ProgressBar, ProgressStyle};
use tracing::debug;
use tracing_subscriber::EnvFilter;

use patchproof::change_analyzer::analyze_changes;
use patchproof::config::{PatchProofConfig, DEFAULT_CONFIG_FILE};
use patchproof::evidence::{
    build_manifest, load_latest_manifest, save_manifest, VerificationStatus,
};
use patchproof::git_inspector::{find_repo_root, inspect_repository};
use patchproof::report::{
    print_inspect_terminal, print_verify_summary, render_html, render_markdown,
};
use patchproof::security::run_security_checks;
use patchproof::verifier::{confirm_execution, run_checks};

#[derive(Parser)]
#[command(
    name = "patchproof",
    version,
    about = "Verify Before You Ship — Local-first Rust code change verification and evidence engine."
)]
struct Cli {
    /// Path to patchproof.toml configuration file.
    #[arg(short, long, global = true, default_value = DEFAULT_CONFIG_FILE)]
    config: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum ReportFormat {
    Markdown,
    Json,
    Html,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a starter patchproof.toml tailored to this repository.
    Init {
        /// Overwrite existing patchproof.toml if present.
        #[arg(long)]
        force: bool,
    },
    /// Inspect Git changes, dependency modifications, and potential security findings.
    Inspect {
        /// Override base Git ref (defaults to patchproof.toml [git].base).
        #[arg(long)]
        base: Option<String>,
        /// Output machine-readable JSON instead of terminal tables.
        #[arg(long)]
        json: bool,
    },
    /// Run full verification pipeline: Git inspection, security checks, configured commands, and BLAKE3 evidence.
    Verify {
        /// Verification profile name from patchproof.toml (e.g. default, quick, strict).
        #[arg(long, default_value = "default")]
        profile: String,
        /// Explicitly approve execution of configured commands (required for non-interactive CI).
        #[arg(short = 'y', long = "yes")]
        yes: bool,
        /// Show checks that would run without executing shell commands.
        #[arg(long)]
        dry_run: bool,
        /// Override base Git ref.
        #[arg(long)]
        base: Option<String>,
    },
    /// Render a Markdown, JSON, or HTML report from the latest verification evidence.
    Report {
        /// Output format: markdown, json, or html.
        #[arg(short, long, value_enum, default_value_t = ReportFormat::Markdown)]
        format: ReportFormat,
        /// Write report to file instead of printing to stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Display summary status of the most recent verification run.
    Status {
        /// Output raw JSON status manifest.
        #[arg(long)]
        json: bool,
    },
}

fn step_line(idx: usize, total: usize, label: &str, status: &str) {
    println!(
        "[{idx}/{total}] {:<32} {}",
        label,
        status.green().bold()
    );
}

fn run(cli: Cli) -> Result<ExitCode> {
    let cwd = std::env::current_dir().context("Failed to determine current directory")?;
    debug!(cwd = %cwd.display(), "starting patchproof");

    match cli.command {
        Commands::Init { force } => {
            let target_dir = find_repo_root(&cwd).unwrap_or(cwd);
            let cfg_path = if cli.config.is_absolute() {
                cli.config
            } else {
                target_dir.join(&cli.config)
            };
            let created = PatchProofConfig::write_starter(&cfg_path, &target_dir, force)?;
            println!(
                "{} Created {}",
                "PATCHPROOF".cyan().bold(),
                created.display()
            );
            println!("Review configured commands inside patchproof.toml, then run:");
            println!("  patchproof inspect");
            println!("  patchproof verify --yes");
            Ok(ExitCode::SUCCESS)
        }

        Commands::Inspect { base, json } => {
            let repo_root = find_repo_root(&cwd)?;
            let cfg_path = if cli.config.is_absolute() {
                cli.config
            } else {
                repo_root.join(&cli.config)
            };
            let config = PatchProofConfig::load_or_default_for_inspect(&cfg_path, &repo_root)?;
            let base_ref = base.as_deref().unwrap_or(&config.git.base);

            let git = inspect_repository(
                &repo_root,
                base_ref,
                &config.project.allowed_paths,
                &config.security.ignore_paths,
            )?;
            let analysis = analyze_changes(&git, &config);
            let security = run_security_checks(&repo_root, &git, &analysis, &config);

            if json {
                let payload = serde_json::json!({
                    "project": config.project.name,
                    "git": git,
                    "analysis": analysis,
                    "security": security,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                print_inspect_terminal(&config.project.name, &git, &analysis, &security);
            }

            if config.security.fail_on_secrets && security.secret_findings_count > 0 {
                Ok(ExitCode::from(2))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }

        Commands::Verify {
            profile,
            yes,
            dry_run,
            base,
        } => {
            let repo_root = find_repo_root(&cwd)?;
            let cfg_path = if cli.config.is_absolute() {
                cli.config
            } else {
                repo_root.join(&cli.config)
            };
            let config = PatchProofConfig::load(&cfg_path)?;
            let checks = config.resolve_checks(Some(&profile))?;

            println!(
                "\n{} v{}",
                "PATCHPROOF".cyan().bold(),
                env!("CARGO_PKG_VERSION")
            );
            println!("{}", "Code Change Verification Engine".dimmed());
            println!("\nPROJECT: {}\n", config.project.name.bold());

            if dry_run {
                println!("Dry-run mode — no shell commands will be executed:");
                for c in &checks {
                    println!("  - [{}] {}", c.name, c.spec.command);
                }
                return Ok(ExitCode::SUCCESS);
            }

            confirm_execution(&checks, yes)?;

            let base_ref = base.as_deref().unwrap_or(&config.git.base);

            let git = inspect_repository(
                &repo_root,
                base_ref,
                &config.project.allowed_paths,
                &config.security.ignore_paths,
            )?;
            step_line(1, 5, "Git change inspection", "COMPLETE");

            let analysis = analyze_changes(&git, &config);
            step_line(2, 5, "Dependency & change analysis", "COMPLETE");

            let security = run_security_checks(&repo_root, &git, &analysis, &config);
            step_line(3, 5, "Secret & security detection", "COMPLETE");

            let pb = ProgressBar::new_spinner();
            if let Ok(style) = ProgressStyle::with_template("{spinner:.cyan} {msg}") {
                pb.set_style(style);
            }
            pb.set_message("Running configured build & test verification...");
            let check_results = run_checks(&repo_root, &checks, &config);
            pb.finish_and_clear();
            let checks_ok = check_results.iter().filter(|c| c.required).all(|c| c.passed);
            if checks_ok {
                step_line(4, 5, "Build and test verification", "COMPLETE");
            } else {
                println!(
                    "[4/5] {:<32} {}",
                    "Build and test verification",
                    "FAILED".red().bold()
                );
            }

            let manifest = build_manifest(
                &repo_root,
                &config,
                profile,
                git,
                analysis,
                security,
                check_results,
            )?;

            let output_dir = repo_root.join(&config.project.output_dir);
            let _evidence_path = save_manifest(&output_dir, &manifest)?;

            let md_path = output_dir.join("report.md");
            let html_path = output_dir.join("report.html");
            fs::write(&md_path, render_markdown(&manifest))?;
            fs::write(&html_path, render_html(&manifest))?;
            step_line(5, 5, "Evidence & report generation", "COMPLETE");

            let display_report = format!("./{}/report.md", config.project.output_dir);
            print_verify_summary(&manifest, &display_report);

            match manifest.status {
                VerificationStatus::Passed => Ok(ExitCode::SUCCESS),
                VerificationStatus::Failed => Ok(ExitCode::from(1)),
            }
        }

        Commands::Report { format, output } => {
            let repo_root = find_repo_root(&cwd)?;
            let cfg_path = if cli.config.is_absolute() {
                cli.config
            } else {
                repo_root.join(&cli.config)
            };
            let config = PatchProofConfig::load_or_default_for_inspect(&cfg_path, &repo_root)?;
            let output_dir = repo_root.join(&config.project.output_dir);
            let manifest = load_latest_manifest(&output_dir)?;

            let rendered = match format {
                ReportFormat::Markdown => render_markdown(&manifest),
                ReportFormat::Json => serde_json::to_string_pretty(&manifest)?,
                ReportFormat::Html => render_html(&manifest),
            };

            if let Some(out_path) = output {
                fs::write(&out_path, rendered)
                    .with_context(|| format!("Failed to write {}", out_path.display()))?;
                println!("Report saved -> {}", out_path.display());
            } else {
                println!("{rendered}");
            }

            Ok(ExitCode::SUCCESS)
        }

        Commands::Status { json } => {
            let repo_root = find_repo_root(&cwd)?;
            let cfg_path = if cli.config.is_absolute() {
                cli.config
            } else {
                repo_root.join(&cli.config)
            };
            let config = PatchProofConfig::load_or_default_for_inspect(&cfg_path, &repo_root)?;
            let output_dir = repo_root.join(&config.project.output_dir);
            let manifest = load_latest_manifest(&output_dir)?;

            if json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                let display_report = format!("./{}/report.md", config.project.output_dir);
                println!(
                    "\n{} Latest Status ({})",
                    "PATCHPROOF".cyan().bold(),
                    manifest.timestamp_utc
                );
                print_verify_summary(&manifest, &display_report);
            }

            match manifest.status {
                VerificationStatus::Passed => Ok(ExitCode::SUCCESS),
                VerificationStatus::Failed => Ok(ExitCode::from(1)),
            }
        }
    }
}

fn main() -> ExitCode {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{} {err:#}", "error:".red().bold());
            ExitCode::from(1)
        }
    }
}

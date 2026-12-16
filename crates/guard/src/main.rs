//! OwnInternet Guard CLI (milestone 1: check only).

#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use guard::breakin::ListStatus;
use guard::check::{CheckOptions, CheckReport, kev_options, run_check_on_root};
use guard::doctor::run_doctor;
use guard::exit::{EXIT_ERROR, EXIT_FINDINGS, EXIT_OK};
use guard::report::{ReportFormat, render_report};
use guard::sanitize;
use vps_ready::facts::{self, Env};
use vps_ready::sys::{RealFs, RealRunner};

/// Exit codes (also printed by `guard --help` via after_help):
/// 0 = success / no failed or unknown findings
/// 1 = check finished with failed or unknown findings
/// 2 = error
const AFTER_HELP: &str = "\
Exit codes:
  0  ok (no failed or unknown findings)
  1  findings to fix (failed or unknown)
  2  error

Every command accepts --json. check never changes the server.
Milestone 1 is check-only: no apply, confirm, or undo.
KEV needs --kev-file/--fetch-kev plus --security-file/--fetch-security for version checks.";

#[derive(Debug, Parser)]
#[command(
    name = "guard",
    version,
    about = "OwnInternet Guard: check a Linux server (read-only)",
    after_help = AFTER_HELP
)]
struct Cli {
    /// Machine-readable JSON on stdout.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Read-only audit with score and findings.
    Check {
        /// Read files from PATH instead of `/`.
        #[arg(long, value_name = "PATH", default_value = "/")]
        root: PathBuf,
        /// Local CISA KEV JSON file (no network).
        #[arg(long, value_name = "PATH")]
        kev_file: Option<PathBuf>,
        /// Local CVE → fixed package version map (no network).
        #[arg(long, value_name = "PATH")]
        security_file: Option<PathBuf>,
        /// Download the CISA KEV feed (network). Off by default.
        #[arg(long, default_value_t = false)]
        fetch_kev: bool,
        /// Download a security map from --security-url (network). Off by default.
        #[arg(long, default_value_t = false)]
        fetch_security: bool,
        /// HTTPS URL for --fetch-security.
        #[arg(long, value_name = "URL")]
        security_url: Option<String>,
        /// Skip the break-in review inventory.
        #[arg(long, default_value_t = false)]
        no_breakin: bool,
        /// Write the full JSON report to PATH (in addition to stdout format).
        #[arg(long, value_name = "PATH")]
        save: Option<PathBuf>,
    },
    /// Print a before/after style report from a saved check JSON, or run check first.
    Report {
        /// Read files from PATH instead of `/` when running a fresh check.
        #[arg(long, value_name = "PATH", default_value = "/")]
        root: PathBuf,
        /// Output format.
        #[arg(long, value_enum, default_value_t = FormatArg::Text)]
        format: FormatArg,
        /// Previous check JSON from `guard check --json` / `--save`.
        #[arg(long, value_name = "PATH")]
        before: Option<PathBuf>,
        /// Use this saved check JSON instead of scanning the host.
        #[arg(long, value_name = "PATH")]
        from: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        kev_file: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        security_file: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        fetch_kev: bool,
        #[arg(long, default_value_t = false)]
        fetch_security: bool,
        #[arg(long, value_name = "URL")]
        security_url: Option<String>,
    },
    /// Is this system supported, what is missing, what would block a fix.
    Doctor {
        #[arg(long, value_name = "PATH", default_value = "/")]
        root: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FormatArg {
    Text,
    Markdown,
    Json,
    Html,
}

impl From<FormatArg> for ReportFormat {
    fn from(value: FormatArg) -> Self {
        match value {
            FormatArg::Text => Self::Text,
            FormatArg::Markdown => Self::Markdown,
            FormatArg::Json => Self::Json,
            FormatArg::Html => Self::Html,
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("guard: {err:#}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn run() -> anyhow::Result<u8> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Check {
            root,
            kev_file,
            security_file,
            fetch_kev,
            fetch_security,
            security_url,
            no_breakin,
            save,
        } => {
            let options = CheckOptions {
                kev: kev_options(
                    kev_file,
                    security_file,
                    fetch_kev,
                    fetch_security,
                    security_url,
                ),
                breakin: !no_breakin,
            };
            let report = run_check_on_root(&root, &options)?;
            if let Some(path) = save {
                let json = serde_json::to_string_pretty(&report)?;
                std::fs::write(&path, json)
                    .with_context(|| format!("writing {}", path.display()))?;
            }
            print_check(&report, cli.json)?;
            Ok(if report.all_clear() {
                EXIT_OK
            } else {
                EXIT_FINDINGS
            })
        }
        Commands::Report {
            root,
            format,
            before,
            from,
            kev_file,
            security_file,
            fetch_kev,
            fetch_security,
            security_url,
        } => {
            let before_report = match before {
                Some(path) => Some(load_report(&path)?),
                None => None,
            };
            let report = if let Some(path) = from {
                load_report(&path)?
            } else {
                let options = CheckOptions {
                    kev: kev_options(
                        kev_file,
                        security_file,
                        fetch_kev,
                        fetch_security,
                        security_url,
                    ),
                    breakin: true,
                };
                run_check_on_root(&root, &options)?
            };
            let fmt = if cli.json {
                ReportFormat::Json
            } else {
                ReportFormat::from(format)
            };
            let body = render_report(&report, fmt, before_report.as_ref())?;
            let mut out = io::stdout().lock();
            out.write_all(body.as_bytes())?;
            if !body.ends_with('\n') {
                out.write_all(b"\n")?;
            }
            Ok(if report.all_clear() {
                EXIT_OK
            } else {
                EXIT_FINDINGS
            })
        }
        Commands::Doctor { root } => {
            let env = if root.as_path() == std::path::Path::new("/") {
                Env::from_process()
            } else {
                Env::default()
            };
            let facts = facts::collect(&RealFs::new(&root), &RealRunner, &env)
                .context("detecting facts")?;
            let root_user = running_as_root();
            let report = run_doctor(&facts, root_user);
            if cli.json {
                serde_json::to_writer_pretty(io::stdout().lock(), &report)?;
                println!();
            } else {
                println!(
                    "supported: {}  os: {}  init: {}  root: {}",
                    report.supported, report.os, report.init, report.root
                );
                for item in &report.items {
                    let level = match item.level {
                        guard::doctor::DoctorLevel::Ok => "ok",
                        guard::doctor::DoctorLevel::Warn => "warn",
                        guard::doctor::DoctorLevel::Block => "block",
                    };
                    // Guard messages stay whole; only host-derived detail is cleaned.
                    println!("[{level}] {}: {}", item.id, item.message);
                    if let Some(detail) = &item.detail {
                        println!("  detail: {}", detail.text);
                    }
                }
            }
            Ok(if report.supported {
                EXIT_OK
            } else {
                EXIT_FINDINGS
            })
        }
    }
}

fn print_check(report: &CheckReport, json: bool) -> anyhow::Result<()> {
    let mut out = io::stdout().lock();
    if json {
        serde_json::to_writer_pretty(&mut out, report)?;
        out.write_all(b"\n")?;
        return Ok(());
    }
    writeln!(out, "{} things to fix", report.things_to_fix)?;
    writeln!(out, "Score: {}/100", report.score.value)?;
    writeln!(out)?;
    for f in &report.findings {
        if matches!(
            f.status,
            guard::finding::Status::Pass | guard::finding::Status::Skip
        ) {
            continue;
        }
        writeln!(
            out,
            "[{}] {} ({}/{}) {}",
            f.status.as_str().to_ascii_uppercase(),
            f.id,
            f.label.as_str(),
            f.severity.as_str(),
            f.title
        )?;
        for line in f.explanation.lines() {
            writeln!(out, "  {line}")?;
        }
        if let Some(fix) = &f.fix_id {
            writeln!(out, "  fix: {fix}")?;
        }
        writeln!(out, "  next_step: {}", f.next_step.as_str())?;
        writeln!(out)?;
    }
    if let Some(brk) = &report.breakin {
        writeln!(out, "Break-in review (not scored; owner judges):")?;
        print_breakin_list(&mut out, "users", &brk.users)?;
        print_breakin_list(&mut out, "ssh_key_fingerprints", &brk.ssh_key_fingerprints)?;
        print_breakin_list(&mut out, "scheduled_jobs", &brk.scheduled_jobs)?;
        print_breakin_list(&mut out, "services", &brk.services)?;
        print_breakin_list(&mut out, "listeners", &brk.listeners)?;
        writeln!(out)?;
    }
    Ok(())
}

fn print_breakin_list(
    out: &mut impl Write,
    name: &str,
    list: &guard::breakin::BreakinList,
) -> anyhow::Result<()> {
    match list.status {
        ListStatus::CouldNotList => {
            let reason = list
                .reason
                .as_deref()
                .unwrap_or("could not list");
            writeln!(out, "  {name}: {reason}")?;
        }
        ListStatus::Ok if list.items.is_empty() => {
            writeln!(out, "  {name}: (none matched)")?;
        }
        ListStatus::Ok => {
            writeln!(out, "  {name}:")?;
            let texts: Vec<String> = list.items.iter().map(|i| i.text.clone()).collect();
            writeln!(out, "{}", sanitize::format_item_list(&texts))?;
        }
    }
    Ok(())
}

fn load_report(path: &std::path::Path) -> anyhow::Result<CheckReport> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let report: CheckReport = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing check JSON {}", path.display()))?;
    Ok(report)
}

fn running_as_root() -> bool {
    #[cfg(unix)]
    {
        rustix_uid() == 0
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[cfg(unix)]
fn rustix_uid() -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|u| u.parse().ok())
        })
        .unwrap_or(1)
}

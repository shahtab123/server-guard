//! OwnInternet Guard CLI (milestone 2: check + safe fixes).

#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use guard::agent::{self, AGENT_BYPASS_NOTICE};
use guard::breakin::ListStatus;
use guard::check::{CheckOptions, CheckReport, kev_options, run_check_on_root};
use guard::exit::{EXIT_ERROR, EXIT_FINDINGS, EXIT_OK};
use guard::forward;
use guard::report::{ReportFormat, render_report};
use guard::sanitize;
use vps_ready::facts::{self, Env};
use vps_ready::sys::{RealFs, RealRunner};

const AFTER_HELP: &str = "\
Exit codes:
  0  ok
  1  findings / apply rolled back / audit-style fail
  2  error
  3  incomplete rollback
  4  apply pending confirm

check never changes the server. apply shows changes and asks first (--yes to skip).
confirm is refused for assistants; only the owner from a NEW SSH login.
The dead-man timer calls this binary as `rollback ...` and `version`.";

#[derive(Debug, Parser)]
#[command(
    name = "guard",
    version,
    about = "OwnInternet Guard: check and safely fix a Linux server",
    after_help = AFTER_HELP
)]
struct Cli {
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Check {
        #[arg(long, value_name = "PATH", default_value = "/")]
        root: PathBuf,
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
        #[arg(long, default_value_t = false)]
        no_breakin: bool,
        #[arg(long, value_name = "PATH")]
        save: Option<PathBuf>,
    },
    Report {
        #[arg(long, value_name = "PATH", default_value = "/")]
        root: PathBuf,
        #[arg(long, value_enum, default_value_t = FormatArg::Text)]
        format: FormatArg,
        #[arg(long, value_name = "PATH")]
        before: Option<PathBuf>,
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
    Doctor {
        #[arg(long, value_name = "PATH", default_value = "/")]
        root: PathBuf,
    },
    /// Show what apply would change (Personal profile by default).
    Plan {
        #[arg(long, value_name = "NAME|PATH")]
        profile: Option<String>,
        #[arg(long = "module", value_name = "ID")]
        modules: Vec<String>,
    },
    /// Apply the plan after asking. Arms the lockout timer for SSH/firewall.
    Apply {
        #[arg(long, value_name = "NAME|PATH")]
        profile: Option<String>,
        #[arg(long = "module", value_name = "ID")]
        modules: Vec<String>,
        #[arg(long, value_name = "DUR|off", default_value = "5m")]
        deadman: String,
        #[arg(long, short)]
        yes: bool,
        #[arg(long, short = 'n')]
        dry_run: bool,
    },
    /// Keep pending SSH/firewall changes — NEW SSH login only.
    Confirm {
        #[arg(long, value_name = "ID")]
        txn: Option<String>,
        #[arg(long, value_name = "DUR", num_args = 0..=1, default_missing_value = "5m")]
        extend: Option<String>,
    },
    /// Restore a transaction (`rollback` in the engine).
    Undo {
        #[arg(long)]
        last: bool,
        #[arg(long, value_name = "ID")]
        txn: Option<String>,
    },
    /// List transactions. `guard history verify` checks that the add-on history was not edited.
    History {
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
    /// Open the Guard web page (127.0.0.1 only, through an SSH tunnel). Needs sudo.
    Ui {
        #[arg(long, default_value_t = 7420)]
        port: u16,
    },
    /// Watch the server and send alerts (new login, new open port, disk full, CPU high). Needs sudo.
    Watch {
        /// Look once and stop.
        #[arg(long)]
        once: bool,
        /// Seconds between looks.
        #[arg(long, default_value_t = 60)]
        interval: u64,
    },
    /// Alert settings. `--test` sends one test alert to the channel chosen in the UI. Needs sudo.
    Alerts {
        #[arg(long)]
        test: bool,
    },
    /// Add-ons installed on request: `plan|run <install|remove> <id>`, `status <id>`, `data <id>`, `unblock <id> <ip>`. Needs sudo.
    Addon {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// MCP server on standard input and output for AI assistants (`ssh server guard mcp`). Read-only tools.
    Mcp,
    /// What is out of date: `status`, `refresh` (runs apt-get update). Needs sudo.
    Updates {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Machine-speed alarm limit: `status`, `set <count> <minutes>`, `reset`. Needs sudo.
    Speed {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run the watcher as a service: `install`, `remove`, `status`. Needs sudo.
    WatchService {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Decoys: `plant`, `remove`, `status`, `ai-on`, `ai-off`, `ssh-on`, `ssh-off`. Needs sudo.
    Decoys {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Internal: the fake AI service, started by `guard watch` without privileges.
    #[command(hide = true)]
    TrapServe {
        #[arg(long)]
        port: u16,
    },
    /// Internal: the slow SSH trap, started by `guard watch` without privileges.
    #[command(hide = true)]
    TarpitServe {
        #[arg(long)]
        port: u16,
    },
    /// What the internet can reach on a server, seen from outside. Run it from your own computer on a server you own.
    Outside {
        /// One server name or address.
        host: String,
    },
    /// Lock down secret files other users can read: `plan`, `lock <hash>`, `restore`. Needs sudo.
    Secrets {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// If you think the server is hacked: `evidence`, `lock <your-ip> [ssh-port]`, `undo`. Needs sudo.
    Panic {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Temporary SSH keys that expire by themselves: `add <user> <hours> <public key>`, `list`, `prune`, `revoke <id>`. Needs sudo.
    Keys {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Replace this program with the newest release, only when you ask: `check`, `install`, `rollback`, `status`. Needs sudo.
    Selfupdate {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Known flaws (CVEs) in installed packages, from the Debian or Ubuntu advisories via osv.dev: `scan [--json]`, `last [--json]`. Needs sudo and the network; blocked by offline mode.
    Cves {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Watch important files for changes: `status`, `start <system|ssh|systemd|web>...`, `stop`, `check [--json]`, `accept`. Needs sudo.
    Fim {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Containers that run as root or mount host folders, and image flaws: `check`, `scan`, `last [--json]`. Needs sudo.
    Containers {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Check a domain's email protection, DNSSEC, CAA, dangling names and certificate: `check <domain>`, `last`. Uses the internet.
    Domain {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Check against a profile (baseline, web, database, production, development): `list`, `run <profile> [--json]`. Needs sudo.
    Compliance {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Look for unusual programs and connections: `scan [--json]`, `last [--json]`. Needs sudo.
    Anomaly {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Daily and weekly reports: `preview daily|weekly`, `send daily|weekly`. Needs sudo.
    Digest {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Save evidence for an investigation: `save`, `list`, `report <name>`. Needs sudo.
    Incident {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Look at the websites this server hosts, and only those: `list`, `run <site>`. Needs sudo.
    Sitecheck {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Scan folders for leaked keys with the Leaked-key scan add-on (TruffleHog): `list`, `run <folder> [--git] [--as-root] [--verify]`. Needs sudo.
    Leakscan {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Hide SSH behind a private network (WireGuard or Tailscale), in two steps: `status`, `plan|apply wg|ts|via`, `config <name>`. Needs sudo.
    Private {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Opt-in notice when a newer Guard exists (never updates itself): `status`, `on <https-address>`, `off`, `now`. Needs sudo.
    Updatecheck {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Warn when a package your project uses has a known vulnerability: `status`, `on <folder>...`, `off`, `scan`. Needs sudo; asks api.osv.dev (names and versions only).
    Codewatch {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Your results grouped by what an auditor asks about (SOC 2 and ISO 27001 areas). Needs sudo.
    Areas,
    /// What changed since the last time you looked. Needs sudo.
    Changes {
        /// Compare without saving this check as the new starting point.
        #[arg(long, default_value_t = false)]
        peek: bool,
    },
    /// `export` writes how this server is set up; `plan <file>` lists the steps for a new one. No secrets are stored.
    Rebuild {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// One table for many servers from their saved `guard check --json` files: `summary <report.json>...`. Reads files only.
    Fleet {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// The Apache web firewall add-on: `status`, `block`, `detect`, `recent`. Needs sudo.
    Webfw {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Opt-in: block addresses that use the fake AI service or a decoy key for 24 hours: `status`, `on`, `off`, `list`, `block <address>`. Needs sudo.
    Trapblock {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Stop strange outgoing connections: `status`, `on [extra tcp ports]`, `off`. Needs sudo.
    Outbound {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Alert when a program starts from /tmp and other open folders: `status`, `on`, `off`. Needs sudo and auditd.
    Auditlog {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Tighten who can edit scheduled jobs and SSH key lists: `plan`, `apply <hash>`, `restore`. Needs sudo.
    Perms {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Signed community fix packs: `plan <file>`, `apply <file> <hash>`, `restore`. Needs sudo.
    Fixpack {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Offline mode, no network connection of Guard's own: `on`, `off`, `status`.
    Offline {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Encrypted backups with a test restore: `status`, `setup <folder> <what>...`, `run`, `test`, `auto`, `schedule on|off`. Needs sudo.
    Backup {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Easy https for your app: `list`, `add <domain> <port>`, `remove <domain>`. Needs sudo.
    Https {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Harmless practice attacks that prove decoys and alerts work. Needs sudo.
    Drill,
    /// Web shell watch: `list`, `quarantine <path>`, `restore <name>`. Needs sudo.
    Webshell {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Internal: the unprivileged web process started by `guard ui`.
    #[command(hide = true)]
    UiWeb {
        #[arg(long, default_value_t = 7420)]
        port: u16,
    },
    /// Whole plan from guard.toml / Personal; changes nothing.
    Setup {
        #[arg(long)]
        plan: bool,
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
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
    let raw: Vec<_> = std::env::args_os().collect();
    // Dead-man / version: answer before clap so hidden flags always work.
    if forward::is_engine_forward(&raw) {
        return forward::run_forwarded(raw);
    }

    if let Some(cmd) = agent::subcommand_from_args(&raw) {
        if agent::is_agent_context() && !agent::agent_allows(&cmd) {
            eprintln!(
                "guard-agent may only run check, plan, report, doctor and setup --plan.\n{AGENT_BYPASS_NOTICE}"
            );
            return ExitCode::from(EXIT_ERROR);
        }
        if agent::is_agent_context() {
            eprintln!("{AGENT_BYPASS_NOTICE}");
        }
    }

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
            let report = guard::doctor::run_doctor(&facts, running_as_root());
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
        Commands::Plan { profile, modules } => {
            guard::apply_cmd::plan(profile.as_deref(), &modules, cli.json)
        }
        Commands::Apply {
            profile,
            modules,
            deadman,
            yes,
            dry_run,
        } => {
            let deadman_explicit = guard::apply_cmd::deadman_on_cmdline(std::env::args_os());
            guard::apply_cmd::apply(
                profile.as_deref(),
                &modules,
                &deadman,
                yes,
                dry_run,
                cli.json,
                deadman_explicit,
            )
        }
        Commands::Confirm { txn, extend } => {
            guard::apply_cmd::confirm(txn.as_deref(), extend.as_deref(), cli.json)
        }
        Commands::Undo { last, txn } => guard::apply_cmd::undo(last, txn.as_deref(), cli.json),
        Commands::History { args } if args.first().map(String::as_str) == Some("verify") => {
            guard::chain::cli_verify(std::path::Path::new(guard::addons::HISTORY_FILE))
        }
        Commands::History { .. } => guard::apply_cmd::history(cli.json),
        Commands::Ui { port } => guard::ui::run_ui(port),
        Commands::UiWeb { port } => guard::ui::run_web(port),
        Commands::Watch { once, interval } => {
            if once {
                if !guard::root::running_as_root() {
                    anyhow::bail!("guard watch needs sudo");
                }
                let (sent, failed) = guard::watch::once();
                println!("Looked once. {sent} alert(s) sent.");
                for f in &failed {
                    eprintln!("{f}");
                }
                Ok(u8::from(!failed.is_empty()))
            } else {
                guard::watch::run_loop(interval)
            }
        }
        Commands::Addon { args } => guard::addons::cli(&args),
        Commands::Mcp => guard::mcp::run(),
        Commands::Updates { args } => guard::updates::cli(&args),
        Commands::Speed { args } => guard::speed::cli(&args),
        Commands::WatchService { args } => guard::watchsvc::cli(&args),
        Commands::Decoys { args } => guard::decoys::cli(&args),
        Commands::TrapServe { port } => guard::decoys::serve(port),
        Commands::TarpitServe { port } => guard::tarpit::serve(port),
        Commands::Webshell { args } => guard::webshell::cli(&args),
        Commands::Secrets { args } => guard::secretfix::cli(&args),
        Commands::Panic { args } => guard::panic::cli(&args),
        Commands::Keys { args } => guard::keys::cli(&args),
        Commands::Changes { peek } => guard::changes::cli(peek),
        Commands::Areas => guard::areas::cli(),
        Commands::Selfupdate { args } => guard::selfupdate::cli(&args),
        Commands::Private { args } => guard::private::cli(&args),
        Commands::Leakscan { args } => guard::leakscan::cli(&args),
        Commands::Sitecheck { args } => guard::sitecheck::cli(&args),
        Commands::Cves { args } => guard::cves::cli(&args),
        Commands::Fim { args } => guard::fim::cli(&args),
        Commands::Domain { args } => guard::domaincheck::cli(&args),
        Commands::Containers { args } => guard::containerscan::cli(&args),
        Commands::Compliance { args } => guard::compliance::cli(&args),
        Commands::Anomaly { args } => guard::anomaly::cli(&args),
        Commands::Digest { args } => guard::digest::cli(&args),
        Commands::Incident { args } => guard::incident::cli(&args),
        Commands::Updatecheck { args } => guard::updatecheck::cli(&args),
        Commands::Codewatch { args } => guard::codewatch::cli(&args),
        Commands::Rebuild { args } => guard::rebuild::cli(&args),
        Commands::Outbound { args } => guard::outbound::cli(&args),
        Commands::Trapblock { args } => guard::trapblock::cli(&args),
        Commands::Webfw { args } => guard::webfw::cli(&args),
        Commands::Fleet { args } => guard::fleet::cli(&args),
        Commands::Backup { args } => guard::backup::cli(&args),
        Commands::Perms { args } => guard::permfix::cli(&args),
        Commands::Fixpack { args } => guard::fixpack::cli(&args),
        Commands::Offline { args } => guard::offline::cli(&args),
        Commands::Auditlog { args } => guard::auditlog::cli(&args),
        Commands::Https { args } => guard::https::cli(&args),
        Commands::Drill => guard::drill::cli(&[]),
        Commands::Outside { host } => guard::outside::cli(&[host], cli.json),
        Commands::Alerts { test } => guard::watch::alerts_cmd(test),
        Commands::Setup { plan, config } => {
            if !plan {
                anyhow::bail!("setup requires --plan (milestone 2); it changes nothing");
            }
            guard::apply_cmd::setup_plan(config.as_deref(), cli.json)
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
            let reason = list.reason.as_deref().unwrap_or("could not list");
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
    serde_json::from_slice(&bytes).with_context(|| format!("parsing check JSON {}", path.display()))
}

fn running_as_root() -> bool {
    #[cfg(unix)]
    {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("Uid:"))
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|u| u.parse().ok())
            })
            .unwrap_or(1)
            == 0
    }
    #[cfg(not(unix))]
    {
        false
    }
}

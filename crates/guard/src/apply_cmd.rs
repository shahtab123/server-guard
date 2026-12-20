//! `plan` / `apply` / `confirm` / `undo` / `history` / `setup` via vps-ready's CLI.

use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::Parser;
use serde::Serialize;
use serde_json::json;

use crate::profile::{self, PERSONAL_MODULES, findings_cleared_by};
use crate::rescue::RescueSheet;

/// Parse a dead-man window like upstream (`5m`, `90s`, `2m30s`).
pub fn parse_window(text: &str) -> anyhow::Result<Duration> {
    if text == "off" {
        bail!("use --deadman off only via apply's dedicated flag handling");
    }
    let bad = || anyhow::anyhow!("`{text}` is not a duration such as 90s, 5m or 2m30s");
    let mut secs = 0u64;
    let mut rest = text;
    while !rest.is_empty() {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return Err(bad());
        }
        let n: u64 = rest[..digits].parse().map_err(|_| bad())?;
        let unit = match rest[digits..].chars().next() {
            Some('m') => 60,
            Some('s') => 1,
            _ => return Err(bad()),
        };
        secs = n
            .checked_mul(unit)
            .and_then(|s| secs.checked_add(s))
            .ok_or_else(bad)?;
        rest = &rest[digits + 1..];
    }
    if !(60..=1800).contains(&secs) {
        bail!("deadman window must be between 1m and 30m");
    }
    Ok(Duration::from_secs(secs))
}

pub(crate) fn run_vps(args: &[&str]) -> anyhow::Result<ExitCode> {
    let mut full = vec!["vps-ready".to_owned()];
    full.extend(args.iter().map(|s| (*s).to_owned()));
    let cli = vps_ready::cli::Cli::parse_from(&full);
    vps_ready::cli::run(&cli)
}

fn profile_arg(profile: Option<&str>, tmp: &Path) -> anyhow::Result<String> {
    profile::resolve_profile(profile, tmp)
}

/// Print which finding IDs each Personal module can clear.
pub fn write_finding_map(out: &mut dyn Write) -> io::Result<()> {
    writeln!(out, "Personal profile — findings each fix clears:")?;
    for id in PERSONAL_MODULES {
        let finds = findings_cleared_by(id);
        if finds.is_empty() {
            writeln!(out, "  {id}: (see audit controls)")?;
        } else {
            writeln!(out, "  {id}: {}", finds.join(", "))?;
        }
    }
    writeln!(out, "next_step: assistant")?;
    Ok(())
}

#[derive(Serialize)]
struct JsonEnvelope<'a, T: Serialize> {
    command: &'a str,
    next_step: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    rescue: Option<&'a RescueSheet>,
    #[serde(skip_serializing_if = "Option::is_none")]
    finding_map: Option<&'a serde_json::Value>,
    result: T,
}

pub fn plan(profile: Option<&str>, modules: &[String], json: bool) -> anyhow::Result<u8> {
    let tmp = tempfile_dir()?;
    let profile_path = profile_arg(profile, &tmp)?;
    let owned: Vec<String> = modules.to_vec();
    let mut args: Vec<&str> = vec!["plan"];
    if profile.is_some() || modules.is_empty() {
        args.push("--profile");
        args.push(&profile_path);
    }
    for m in &owned {
        args.push("--module");
        args.push(m.as_str());
    }
    if json {
        args.push("--json");
    }
    if !json {
        write_finding_map(&mut io::stdout().lock())?;
        writeln!(io::stdout())?;
    }
    let code = run_vps(&args)?;
    if json {
        // Upstream plan --json already printed; add a sibling line with map + next_step.
        let map: serde_json::Value = PERSONAL_MODULES
            .iter()
            .map(|id| ((*id).to_owned(), json!(findings_cleared_by(id))))
            .collect::<serde_json::Map<_, _>>()
            .into();
        let extra = json!({
            "next_step": "assistant",
            "finding_map": map,
            "note": "plan changes nothing; apply shows the same changes and asks first"
        });
        eprintln!("{}", serde_json::to_string_pretty(&extra)?);
    }
    Ok(exit_u8(code))
}

/// Lockout modules that may not be selected with bare `--module` unless the
/// caller passed an explicit `--deadman DUR` (timer armed) or `--deadman off`.
const LOCKOUT_MODULES: &[&str] = &["ssh.server", "firewall.inbound"];

/// True when argv contains an explicit `--deadman` / `--deadman=…` flag.
#[must_use]
pub fn deadman_on_cmdline(args: impl IntoIterator<Item = impl AsRef<std::ffi::OsStr>>) -> bool {
    args.into_iter().any(|a| {
        let s = a.as_ref().to_string_lossy();
        s == "--deadman" || s.starts_with("--deadman=")
    })
}

fn refuse_lockout_without_explicit_deadman(
    profile: Option<&str>,
    modules: &[String],
    deadman_explicit: bool,
) -> anyhow::Result<()> {
    if profile.is_some() || deadman_explicit {
        return Ok(());
    }
    for m in modules {
        if LOCKOUT_MODULES.contains(&m.as_str()) {
            bail!(
                "`--module {m}` without `--profile` requires an explicit `--deadman DUR` \
                 (arms the lockout timer) or `--deadman off`; refusing to apply a lockout \
                 module with only the default deadman"
            );
        }
    }
    Ok(())
}

pub fn apply(
    profile: Option<&str>,
    modules: &[String],
    deadman: &str,
    yes: bool,
    dry_run: bool,
    json: bool,
    deadman_explicit: bool,
) -> anyhow::Result<u8> {
    refuse_lockout_without_explicit_deadman(profile, modules, deadman_explicit)?;

    let tmp = tempfile_dir()?;
    let profile_path = profile_arg(profile, &tmp)?;
    let window = if deadman == "off" {
        None
    } else {
        Some(parse_window(deadman)?)
    };

    let rescue = window.map(RescueSheet::for_window);
    if let Some(sheet) = &rescue {
        if json {
            let env = JsonEnvelope {
                command: "apply",
                next_step: "owner",
                rescue: Some(sheet),
                finding_map: None,
                result: json!({"phase": "rescue_sheet"}),
            };
            serde_json::to_writer_pretty(io::stdout().lock(), &env)?;
            println!();
        } else {
            sheet.write_text(&mut io::stdout().lock())?;
            writeln!(io::stdout())?;
        }
    }

    if !yes && !dry_run && !io::stdin().is_terminal() {
        bail!("apply needs --yes when stdin is not a terminal (after showing the plan)");
    }

    // Upstream apply has no --json; wrap our own envelope (PLAN: add in guard).
    // With only `--module` and no `--profile`, omit the profile so modules that
    // Personal does not enable (e.g. test.deadman) still run — same as upstream.
    let mut args: Vec<String> = vec!["apply".into()];
    if profile.is_some() || modules.is_empty() {
        args.push("--profile".into());
        args.push(profile_path);
    }
    args.push("--deadman".into());
    args.push(deadman.to_owned());
    for m in modules {
        args.push("--module".into());
        args.push(m.clone());
    }
    if yes {
        args.push("--yes".into());
    }
    if dry_run {
        args.push("--dry-run".into());
    }

    let str_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let code = run_vps(&str_refs)?;
    let exit = exit_u8(code);
    // A custom profile with no --module is not the Personal set: do not read that set back.
    if !json && (exit == 0 || exit == 4) && !(modules.is_empty() && profile.is_some()) {
        print_readback(modules, dry_run);
    }
    if json {
        let done = JsonEnvelope {
            command: "apply",
            next_step: if window.is_some() && exit == 4 {
                "owner"
            } else {
                "assistant"
            },
            rescue: rescue.as_ref(),
            finding_map: None,
            result: json!({
                "exit": exit,
                "pending_confirm": exit == 4,
                "note": "If a confirm is pending, run `guard confirm` from a NEW SSH login."
            }),
        };
        serde_json::to_writer_pretty(io::stdout().lock(), &done)?;
        println!();
    }
    Ok(exit)
}

pub fn confirm(txn: Option<&str>, extend: Option<&str>, json: bool) -> anyhow::Result<u8> {
    if crate::agent::is_assistant_context() {
        bail!(
            "confirm is refused for assistants; the owner must run it from a NEW SSH login. \
             {}",
            crate::agent::AGENT_BYPASS_NOTICE
        );
    }
    // Upstream confirm has no --json.
    let mut args: Vec<String> = vec!["confirm".into()];
    if let Some(id) = txn {
        args.push("--txn".into());
        args.push(id.to_owned());
    }
    if let Some(d) = extend {
        args.push("--extend".into());
        args.push(d.to_owned());
    }
    let str_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let code = run_vps(&str_refs)?;
    let exit = exit_u8(code);
    if json {
        let body = JsonEnvelope {
            command: "confirm",
            next_step: "assistant",
            rescue: None,
            finding_map: None,
            result: json!({ "exit": exit }),
        };
        serde_json::to_writer_pretty(io::stdout().lock(), &body)?;
        println!();
    }
    Ok(exit)
}

pub fn undo(last: bool, txn: Option<&str>, json: bool) -> anyhow::Result<u8> {
    let mut args: Vec<String> = vec!["rollback".into()];
    if last {
        args.push("--last".into());
    } else if let Some(id) = txn {
        args.push("--txn".into());
        args.push(id.to_owned());
    } else {
        bail!("undo needs --last or --txn ID");
    }
    // Upstream rollback has no --json.
    let str_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let code = run_vps(&str_refs)?;
    let exit = exit_u8(code);
    if json {
        let body = JsonEnvelope {
            command: "undo",
            next_step: "assistant",
            rescue: None,
            finding_map: None,
            result: json!({ "exit": exit }),
        };
        serde_json::to_writer_pretty(io::stdout().lock(), &body)?;
        println!();
    }
    Ok(exit)
}

pub fn history(json: bool) -> anyhow::Result<u8> {
    // Upstream history supports --json; add next_step beside it.
    let args: Vec<&str> = if json {
        vec!["history", "--json"]
    } else {
        vec!["history"]
    };
    let code = run_vps(&args)?;
    if !json {
        // Add-on installs, updates and removals are not engine transactions; list them after.
        let file = std::fs::read_to_string(crate::addons::HISTORY_FILE).unwrap_or_default();
        let text = crate::addons::history_text(&file, 20);
        if !text.is_empty() {
            println!("\nAdd-on changes (newest first)\n{text}");
        }
    }
    if json {
        eprintln!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "next_step": "assistant",
                "command": "history"
            }))?
        );
    }
    Ok(exit_u8(code))
}

/// `guard setup --plan [--json]` from a guard.toml (or Personal default). Changes nothing.
pub fn setup_plan(config: Option<&Path>, json: bool) -> anyhow::Result<u8> {
    let tmp = tempfile_dir()?;
    let profile_path = if let Some(cfg) = config {
        // Accept a guard.toml that either is a profile or points at one.
        let text =
            std::fs::read_to_string(cfg).with_context(|| format!("reading {}", cfg.display()))?;
        if text.contains("[modules.") || text.contains("extends") {
            cfg.display().to_string()
        } else {
            // Minimal stub: treat as Personal
            profile_arg(Some("personal"), &tmp)?
        }
    } else {
        profile_arg(Some("personal"), &tmp)?
    };

    if json {
        let map: serde_json::Value = PERSONAL_MODULES
            .iter()
            .map(|id| ((*id).to_owned(), json!(findings_cleared_by(id))))
            .collect::<serde_json::Map<_, _>>()
            .into();
        let header = json!({
            "command": "setup",
            "mode": "plan",
            "changes": false,
            "next_step": "assistant",
            "finding_map": map,
            "profile": profile_path,
        });
        serde_json::to_writer_pretty(io::stdout().lock(), &header)?;
        println!();
    } else {
        writeln!(
            io::stdout(),
            "setup --plan (changes nothing). Profile: {profile_path}"
        )?;
        write_finding_map(&mut io::stdout().lock())?;
    }

    let mut args = vec!["plan", "--profile", profile_path.as_str()];
    if json {
        args.push("--json");
    }
    let code = run_vps(&args)?;
    Ok(exit_u8(code))
}

fn tempfile_dir() -> anyhow::Result<std::path::PathBuf> {
    let dir = std::env::temp_dir().join(format!("guard-profile-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub(crate) fn exit_u8(code: ExitCode) -> u8 {
    // ExitCode has no public as_u8 on stable in all versions; use to_string trick via Debug?
    // Actually we can use: code is SUCCESS -> 0, else try known constants.
    if code == ExitCode::SUCCESS {
        0
    } else if code == ExitCode::from(1) {
        1
    } else if code == ExitCode::from(3) {
        3
    } else if code == ExitCode::from(4) {
        4
    } else {
        2
    }
}

use std::io::IsTerminal;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadman_on_cmdline_detects_flag() {
        assert!(deadman_on_cmdline(["guard", "apply", "--deadman", "1m"]));
        assert!(deadman_on_cmdline(["guard", "apply", "--deadman=off"]));
        assert!(!deadman_on_cmdline(["guard", "apply", "--yes"]));
    }

    #[test]
    fn lockout_module_without_profile_needs_explicit_deadman() {
        let mods = vec!["ssh.server".into()];
        assert!(refuse_lockout_without_explicit_deadman(None, &mods, false).is_err());
        assert!(refuse_lockout_without_explicit_deadman(None, &mods, true).is_ok());
        assert!(refuse_lockout_without_explicit_deadman(Some("personal"), &mods, false).is_ok());
        let safe = vec!["kernel.sysctl".into()];
        assert!(refuse_lockout_without_explicit_deadman(None, &safe, false).is_ok());
    }
}

/// One line per fix: did the system really change? Read from a fresh check, never from the fix's own exit code.
#[must_use]
pub fn readback_lines(report: &crate::check::CheckReport, modules: &[String]) -> Vec<String> {
    use crate::finding::Status;
    let mut out = Vec::new();
    for m in modules {
        let ids = crate::profile::findings_cleared_by(m);
        if ids.is_empty() {
            continue;
        }
        let mine: Vec<_> = report
            .findings
            .iter()
            .filter(|f| ids.contains(&f.id.as_str()))
            .collect();
        let bad: Vec<&str> = mine
            .iter()
            .filter(|f| f.status == Status::Fail)
            .map(|f| f.id.as_str())
            .collect();
        let line = if mine.is_empty() {
            format!("{m}: could not be read back")
        } else if !bad.is_empty() {
            format!(
                "{m}: DID NOT TAKE EFFECT ({} still failing)",
                bad.join(", ")
            )
        } else if mine.iter().any(|f| f.status == Status::Unknown) {
            format!("{m}: could not be confirmed")
        } else {
            format!("{m}: confirmed")
        };
        out.push(line);
    }
    out
}

/// Prints what a fresh check says about the modules that were just applied.
fn print_readback(modules: &[String], dry_run: bool) {
    if dry_run {
        println!("\nSimulated: nothing was changed.");
        return;
    }
    let mods: Vec<String> = if modules.is_empty() {
        crate::profile::PERSONAL_MODULES
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    } else {
        modules.to_vec()
    };
    let options = crate::check::CheckOptions {
        kev: crate::check::kev_options(None, None, false, false, None),
        breakin: false,
    };
    match crate::check::run_check_on_root(Path::new("/"), &options) {
        Ok(r) => {
            let lines = readback_lines(&r, &mods);
            if !lines.is_empty() {
                println!("\nRead back from the system just now:");
                for l in lines {
                    println!("  {l}");
                }
            }
        }
        Err(_) => println!("\nCould not read the system back to confirm the changes."),
    }
}

#[cfg(test)]
mod readback_tests {
    use super::*;
    use crate::finding::{Actor, GuardFinding, SeverityJson, Status};

    fn report(items: &[(&str, Status)]) -> crate::check::CheckReport {
        let findings: Vec<GuardFinding> = items
            .iter()
            .map(|(id, status)| GuardFinding {
                id: (*id).into(),
                status: *status,
                severity: SeverityJson::High,
                label: crate::label::Label::Must,
                title: String::new(),
                explanation: String::new(),
                fix_id: None,
                next_step: Actor::Owner,
                detail: None,
            })
            .collect();
        let score = crate::score::score_of(&findings);
        crate::check::CheckReport {
            tool: "guard".into(),
            schema: 1,
            things_to_fix: score.things_to_fix(),
            score,
            findings,
            notices: vec![],
            breakin: None,
        }
    }

    #[test]
    fn a_fix_is_confirmed_only_when_the_fresh_check_says_so() {
        let mods = vec![
            "ssh.bruteforce".to_owned(),
            "updates.auto".to_owned(),
            "nothing.known".to_owned(),
        ];
        let r = report(&[
            ("SSH-008", Status::Pass),
            ("UPD-001", Status::Fail),
            ("UPD-002", Status::Pass),
        ]);
        let l = readback_lines(&r, &mods);
        assert_eq!(l.len(), 2, "an unknown module is not mentioned");
        assert_eq!(l[0], "ssh.bruteforce: confirmed");
        assert!(l[1].contains("DID NOT TAKE EFFECT") && l[1].contains("UPD-001"));
        let unknown = report(&[("SSH-008", Status::Unknown)]);
        assert!(
            readback_lines(&unknown, &["ssh.bruteforce".to_owned()])[0]
                .contains("could not be confirmed")
        );
        assert!(
            readback_lines(&report(&[]), &["ssh.bruteforce".to_owned()])[0]
                .contains("could not be read back")
        );
    }
}

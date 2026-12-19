//! Audit-log watch: tells the owner when a program is started from a folder anyone can write to
//! (`/tmp`, `/var/tmp`, `/dev/shm`, the web folders). Attackers drop a tool there and run it.
//!
//! Guard does not install anything. It turns on one rule in the Linux audit system (auditd must already be
//! installed) and reads what that rule logs. Only the program's path and the user id are used.

use std::collections::BTreeSet;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::sanitize;
use crate::webshell::Finding;

/// The audit log.
pub const LOG: &str = "/var/log/audit/audit.log";
/// Where the read position is kept: `<inode> <offset>`.
pub const POS: &str = "/var/lib/guard/auditlog.pos";
/// Our rule file.
pub const RULES: &str = "/etc/audit/rules.d/guard-exec.rules";
/// The key our rule stamps on each record.
pub const KEY: &str = "guard-exec";
/// Folders watched.
pub const DIRS: &[&str] = &["/tmp", "/var/tmp", "/dev/shm", "/var/www"];
/// Most bytes read in one round, so a flood cannot stall the watcher.
const MAX_READ: u64 = 4 * 1024 * 1024;
/// Most alerts from one round.
const MAX_FINDINGS: usize = 5;

/// The rule file text.
#[must_use]
pub fn rules_text(x86_64: bool, dirs: &[&str]) -> String {
    let mut s = String::from(
        "# Written by Guard: tell us when a program starts from a folder anyone can write to.\n",
    );
    for d in dirs {
        s.push_str(&format!(
            "-a always,exit -F arch=b64 -S execve -F dir={d} -k {KEY}\n"
        ));
        if x86_64 {
            s.push_str(&format!(
                "-a always,exit -F arch=b32 -S execve -F dir={d} -k {KEY}\n"
            ));
        }
    }
    s
}

fn field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let pat = format!(" {name}=");
    let start = line.find(&pat)? + pat.len();
    let rest = &line[start..];
    Some(rest.split(' ').next().unwrap_or(rest))
}

fn unhex(s: &str) -> Option<String> {
    if !s.len().is_multiple_of(2) || s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect();
    Some(String::from_utf8_lossy(&bytes?).into_owned())
}

/// Program path and user id from one audit line that carries our key; `None` for any other line.
#[must_use]
pub fn parse_exec(line: &str) -> Option<(String, String)> {
    if !line.starts_with("type=SYSCALL") || !line.contains(&format!("key=\"{KEY}\"")) {
        return None;
    }
    let exe = field(line, "exe")?;
    let exe = match exe.strip_prefix('"').and_then(|e| e.strip_suffix('"')) {
        Some(plain) => plain.to_owned(),
        None => unhex(exe)?,
    };
    let uid = field(line, "uid").unwrap_or("?").to_owned();
    Some((exe, uid))
}

/// New findings from the lines in `text`, one per program path.
#[must_use]
pub fn findings_from(text: &str) -> Vec<Finding> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((exe, uid)) = parse_exec(line) else {
            continue;
        };
        if !seen.insert(exe.clone()) {
            continue;
        }
        let who = if uid == "0" {
            "root".to_owned()
        } else {
            format!("user id {}", sanitize::clean(&uid))
        };
        out.push(Finding {
            kind: "audit".into(),
            target: sanitize::clean(&exe),
            reason: format!("a program was started from a folder anyone can write to, by {who}"),
            urgent: true,
        });
        if out.len() >= MAX_FINDINGS {
            break;
        }
    }
    out
}

/// Reads what was added to `log` since last time. The first run starts at the end (old history is not alarming news).
/// A replaced or shortened log is read from its start. Only complete lines are used; a half-written one waits for next time.
#[must_use]
pub fn look(log: &Path, pos_file: &Path) -> Vec<Finding> {
    let Ok(meta) = std::fs::metadata(log) else {
        return Vec::new();
    };
    let saved: Option<(u64, u64)> = std::fs::read_to_string(pos_file).ok().and_then(|t| {
        let mut it = t.split_whitespace();
        Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
    });
    let (ino, len) = (meta.ino(), meta.len());
    let start = match saved {
        None => len,
        Some((i, off)) if i == ino && off <= len => off,
        Some(_) => 0,
    };
    let want = (len - start).min(MAX_READ);
    let mut buf = Vec::new();
    let read = std::fs::File::open(log).and_then(|mut f| {
        f.seek(SeekFrom::Start(start))?;
        f.take(want).read_to_end(&mut buf)
    });
    if read.is_err() {
        return Vec::new();
    }
    let complete = buf.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    let found = findings_from(&String::from_utf8_lossy(&buf[..complete]));
    save_pos(pos_file, ino, start + complete as u64);
    found
}

fn save_pos(file: &Path, ino: u64, off: u64) {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(d) = file.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let tmp = file.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let ok = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| std::io::Write::write_all(&mut f, format!("{ino} {off}\n").as_bytes()));
    if ok.is_ok() {
        let _ = std::fs::rename(&tmp, file);
    }
}

/// The round the watcher runs: new findings, also written to the findings list.
#[must_use]
pub fn round() -> Vec<Finding> {
    if !Path::new(RULES).exists() {
        return Vec::new();
    }
    let found = look(Path::new(LOG), Path::new(POS));
    crate::webshell::record(&found, Path::new(crate::webshell::FINDINGS));
    found
}

fn auditctl() -> Option<&'static str> {
    ["/usr/sbin/auditctl", "/sbin/auditctl"]
        .into_iter()
        .find(|p| Path::new(p).exists())
}

fn load() -> anyhow::Result<()> {
    let out = std::process::Command::new(if Path::new("/usr/sbin/augenrules").exists() {
        "/usr/sbin/augenrules"
    } else {
        "/sbin/augenrules"
    })
    .arg("--load")
    .output()?;
    anyhow::ensure!(
        out.status.success(),
        "the audit system refused the rule: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

/// `guard auditlog on|off|status`. Needs root.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["status"] => {
            println!(
                "{}",
                if Path::new(RULES).exists() {
                    "on"
                } else {
                    "off"
                }
            );
            Ok(0)
        }
        ["on"] => {
            if auditctl().is_none() {
                println!(
                    "The Linux audit system (auditd) is not installed. Install it first, for example: sudo apt install auditd"
                );
                return Ok(1);
            }
            let x86 = std::env::consts::ARCH == "x86_64";
            let present: Vec<&str> = DIRS
                .iter()
                .copied()
                .filter(|d| Path::new(d).is_dir())
                .collect();
            std::fs::create_dir_all("/etc/audit/rules.d")?;
            std::fs::write(RULES, rules_text(x86, &present))?;
            load()?;
            // Start reading from now, not from old history.
            let _ = std::fs::remove_file(POS);
            let _ = look(Path::new(LOG), Path::new(POS));
            println!(
                "Audit-log watch is on. Guard will alert when a program starts from {}.",
                present.join(", ")
            );
            Ok(0)
        }
        ["off"] => {
            let _ = std::fs::remove_file(RULES);
            let _ = std::fs::remove_file(POS);
            if auditctl().is_some() {
                load()?;
            }
            println!("Audit-log watch is off.");
            Ok(0)
        }
        _ => anyhow::bail!("usage: guard auditlog status|on|off"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HIT: &str = r#"type=SYSCALL msg=audit(1.2:3): arch=c000003e syscall=59 success=yes exit=0 uid=33 gid=33 comm="x" exe="/tmp/.x/miner" key="guard-exec""#;

    #[test]
    fn only_our_exec_records_count() {
        assert_eq!(parse_exec(HIT), Some(("/tmp/.x/miner".into(), "33".into())));
        assert!(parse_exec(&HIT.replace("guard-exec", "other")).is_none());
        assert!(
            parse_exec("type=PATH msg=audit(1.2:3): item=0 name=\"/tmp/x\" key=\"guard-exec\"")
                .is_none()
        );
        let hex = HIT.replace("exe=\"/tmp/.x/miner\"", "exe=2F746D702F61");
        assert_eq!(parse_exec(&hex).unwrap().0, "/tmp/a");
    }

    #[test]
    fn rules_cover_each_folder_and_arch() {
        let r = rules_text(true, DIRS);
        assert_eq!(r.matches("-k guard-exec").count(), DIRS.len() * 2);
        assert_eq!(rules_text(false, DIRS).matches("arch=b32").count(), 0);
    }

    #[test]
    fn first_run_skips_history_then_reads_new_lines_only_once() {
        let d = std::env::temp_dir().join(format!("guard-audit-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (log, pos) = (d.join("audit.log"), d.join("pos"));
        std::fs::write(&log, format!("{HIT}\n")).unwrap();
        assert!(look(&log, &pos).is_empty(), "old history is not news");
        let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        std::io::Write::write_all(&mut f, format!("{HIT}\n{HIT}\n").as_bytes()).unwrap();
        assert_eq!(
            look(&log, &pos).len(),
            1,
            "same program is reported once per round"
        );
        assert!(look(&log, &pos).is_empty(), "nothing new the second time");
        // a half-written line waits
        std::io::Write::write_all(
            &mut f,
            HIT.replace("miner", "late")
                .trim_end_matches('"')
                .as_bytes(),
        )
        .unwrap();
        assert!(look(&log, &pos).is_empty());
        std::io::Write::write_all(&mut f, b"\"\n").unwrap();
        assert_eq!(look(&log, &pos)[0].target, "/tmp/.x/late");
        // rotation: a new, smaller file is read from its start
        std::fs::remove_file(&log).unwrap();
        std::fs::write(&log, format!("{}\n", HIT.replace("miner", "after"))).unwrap();
        assert_eq!(look(&log, &pos)[0].target, "/tmp/.x/after");
        let _ = std::fs::remove_dir_all(&d);
    }
}

//! Incident investigation: save the evidence first, read it later, download one report.
//!
//! `save` makes a private folder in `/var/lib/guard/evidence` (the same files as `guard panic evidence`) and adds
//! what an investigator asks for next: the login logs, who is connected over SSH, failed-login counts per address
//! and a list of files changed in the last seven days with their permissions and owners. It changes nothing on
//! the server, so it is safe to run before any fix, lock or rebuild. `report` joins the files into one text file.
//! Everything in the report comes from the server and may be written by an attacker: it is shown as plain text.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{panic, sanitize};

const RECENT_DAYS: u64 = 7;
const RECENT_DIRS: &[&str] = &[
    "/etc",
    "/root",
    "/home",
    "/var/www",
    "/srv",
    "/tmp",
    "/var/tmp",
    "/usr/local",
    "/opt",
    "/dev/shm",
];
const MAX_RECENT: usize = 400;
const AUTH_LOGS: &[&str] = &["/var/log/auth.log", "/var/log/secure"];

/// A saved folder name is the save time (digits, dashes and the UTC mark); anything else is refused.
#[must_use]
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 40
        && id
            .chars()
            .all(|c| c.is_ascii_digit() || c == '-' || c == 'U' || c == 'T' || c == 'C')
}

fn tail_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n") + "\n"
}

/// Top addresses with failed SSH logins, from log text. Returns `(address, count)` worst first.
#[must_use]
pub fn failed_by_address(log: &str) -> Vec<(String, usize)> {
    let mut m: BTreeMap<String, usize> = BTreeMap::new();
    for l in log.lines() {
        if !(l.contains("Failed password") || l.contains("Invalid user")) {
            continue;
        }
        let mut it = l.split_whitespace().peekable();
        while let Some(w) = it.next() {
            let ip = it
                .peek()
                .copied()
                .filter(|x| x.parse::<std::net::IpAddr>().is_ok());
            if let (true, Some(ip)) = (w == "from", ip) {
                *m.entry(ip.to_owned()).or_default() += 1;
            }
        }
    }
    let mut v: Vec<_> = m.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.truncate(15);
    v
}

fn walk_recent(dir: &Path, since: u64, depth: u8, out: &mut Vec<(u64, String)>) {
    if depth > 6 || out.len() >= MAX_RECENT * 4 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(md) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if md.is_dir() {
            walk_recent(&p, since, depth + 1, out);
        } else if md.mtime() >= 0 && md.mtime().unsigned_abs() >= since {
            out.push((
                md.mtime().unsigned_abs(),
                format!(
                    "{} {:o} {}:{} {} bytes  {}",
                    crate::rescue::format_unix(md.mtime().unsigned_abs()),
                    md.mode() & 0o7777,
                    md.uid(),
                    md.gid(),
                    md.len(),
                    sanitize::clean(&p.to_string_lossy())
                ),
            ));
        }
    }
}

/// Files changed in the last seven days, newest first, with permissions and owners.
fn recent_files(now: u64) -> String {
    let since = now.saturating_sub(RECENT_DAYS * 86_400);
    let mut v = Vec::new();
    for d in RECENT_DIRS {
        walk_recent(Path::new(d), since, 0, &mut v);
    }
    v.sort_by_key(|x| std::cmp::Reverse(x.0));
    let total = v.len();
    let mut s =
        format!("Files changed in the last {RECENT_DAYS} days (newest first), {total} found\n");
    for (_, l) in v.iter().take(MAX_RECENT) {
        s.push_str(l);
        s.push('\n');
    }
    if total > MAX_RECENT {
        s.push_str(&format!("... {} more not listed\n", total - MAX_RECENT));
    }
    s
}

pub(crate) fn auth_text() -> String {
    for p in AUTH_LOGS {
        if let Ok(t) = std::fs::read_to_string(p) {
            return t;
        }
    }
    String::new()
}

/// Saves a new evidence folder under `base` and returns it.
pub fn save(base: &Path, now: SystemTime) -> std::io::Result<PathBuf> {
    let dir = panic::evidence(base, now)?;
    let secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let auth = auth_text();
    panic::write_private(
        &dir.join("auth-log-tail.txt"),
        &if auth.is_empty() {
            "(no /var/log/auth.log or /var/log/secure on this server; see ssh-log.txt for the journal)\n".to_owned()
        } else {
            tail_lines(&auth, 600)
        },
    )?;
    let mut f = String::from("Failed SSH logins by address (from the login log)\n");
    let by = failed_by_address(&auth);
    if by.is_empty() {
        f.push_str("none seen in the login log\n");
    }
    for (ip, n) in by {
        f.push_str(&format!("{n:>6}  {ip}\n"));
    }
    write_into(&dir, "failed-logins.txt", &f)?;
    panic::write_private(
        &dir.join("ssh-sessions.txt"),
        &format!(
            "Connected on the SSH port now (ss)\n{}\nLogged in now (who)\n{}\nFailed logins (lastb)\n{}",
            panic::capture(
                "ss",
                &["-tnp", "state", "established", "( sport = :22 )"],
                20
            ),
            panic::capture("who", &["-a"], 20),
            panic::capture("lastb", &["-n", "40", "-a"], 20)
        ),
    )?;
    panic::write_private(&dir.join("recent-files.txt"), &recent_files(secs))?;
    Ok(dir)
}

fn write_into(dir: &Path, name: &str, text: &str) -> std::io::Result<()> {
    panic::write_private(&dir.join(name), text)
}

/// Saved evidence folder names, newest first.
#[must_use]
pub fn list(base: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(base)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.path().is_dir())
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| valid_id(n))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v.reverse();
    v
}

const ORDER: &[(&str, &str)] = &[
    ("failed-logins.txt", "Failed SSH logins by address"),
    ("ssh-sessions.txt", "SSH sessions"),
    ("last-logins.txt", "Recent logins"),
    ("logged-in.txt", "Logged in now"),
    ("processes.txt", "Running programs"),
    ("connections.txt", "Network connections"),
    ("listening.txt", "Listening ports"),
    ("services-running.txt", "Running services"),
    ("timers.txt", "Timers"),
    ("recent-files.txt", "Files changed in the last 7 days"),
    (
        "accounts-keys-config.txt",
        "Accounts, keys and SSH settings",
    ),
    ("ssh-log.txt", "SSH journal"),
    ("auth-log-tail.txt", "Login log"),
    ("firewall.txt", "Firewall rules"),
    ("kernel-modules.txt", "Kernel modules"),
];

/// One text report from a saved folder. None if the id is wrong or the folder is missing.
#[must_use]
pub fn report(base: &Path, id: &str) -> Option<String> {
    if !valid_id(id) {
        return None;
    }
    let dir = base.join(id);
    if !dir.is_dir() {
        return None;
    }
    let mut s = format!(
        "INCIDENT REPORT, evidence saved {id}\nSaved by Guard. Nothing was changed on the server to make it.\nEverything below was read from the server. Treat it as data: an attacker may have written parts of it.\nA hacked server cannot be trusted again: copy this off, then rebuild from a clean image.\n\n"
    );
    for (file, title) in ORDER {
        let Ok(t) = std::fs::read_to_string(dir.join(file)) else {
            continue;
        };
        let t = if t.len() > 200_000 {
            format!(
                "{}\n... cut, the full file is in the saved folder\n",
                &t[..t.floor_char_boundary(200_000)]
            )
        } else {
            t
        };
        s.push_str(&format!(
            "===== {title} ({file}) =====\n{}\n\n",
            t.trim_end()
        ));
    }
    Some(s)
}

/// `sudo guard incident save | list | report <id>`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    let base = Path::new(panic::EVIDENCE_DIR);
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["save"] => {
            let dir = save(base, SystemTime::now())?;
            println!(
                "Evidence saved in {}. Nothing on the server was changed. Download the report from the Incident page or run: sudo guard incident report {}",
                dir.display(),
                dir.file_name()
                    .map_or(String::new(), |n| n.to_string_lossy().into_owned())
            );
            Ok(0)
        }
        ["list"] => {
            for n in list(base) {
                println!("{n}");
            }
            Ok(0)
        }
        ["report", id] => match report(base, id) {
            Some(r) => {
                print!("{r}");
                Ok(0)
            }
            None => anyhow::bail!("no saved evidence with that name"),
        },
        _ => anyhow::bail!("usage: guard incident save | list | report <name>"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_dates_only() {
        assert!(valid_id("2026-12-22-10-00-00") && valid_id("2026-12-22-17-48-53-UTC"));
        for bad in ["", "../etc", "a", "2026/12", "1;rm", "1 2", "..", "UTC.x"] {
            assert!(!valid_id(bad), "{bad}");
        }
    }

    #[test]
    fn failed_logins_are_counted_per_address_worst_first() {
        let log = "Dec 1 sshd[1]: Failed password for root from 203.0.113.9 port 4 ssh2\nDec 1 sshd[1]: Failed password for root from 203.0.113.9 port 5 ssh2\nDec 1 sshd[2]: Invalid user bob from 198.51.100.2 port 1\nDec 1 sshd[2]: Accepted publickey for u from 192.0.2.1 port 1\nDec 1 x: Failed password from not-an-ip port 1\n";
        assert_eq!(
            failed_by_address(log),
            vec![
                ("203.0.113.9".to_owned(), 2),
                ("198.51.100.2".to_owned(), 1)
            ]
        );
    }

    #[test]
    fn a_report_joins_the_saved_files_and_refuses_odd_names() {
        let base = std::env::temp_dir().join(format!("guard-inc-{}", std::process::id()));
        let d = base.join("2026-12-22-10-00-00");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("processes.txt"), "PID 1 init\n").unwrap();
        std::fs::write(d.join("failed-logins.txt"), "    3  203.0.113.9\n").unwrap();
        let r = report(&base, "2026-12-22-10-00-00").unwrap();
        assert!(
            r.contains("INCIDENT REPORT") && r.contains("PID 1 init") && r.contains("203.0.113.9")
        );
        assert!(r.find("Failed SSH logins").unwrap() < r.find("Running programs").unwrap());
        assert!(report(&base, "../x").is_none() && report(&base, "1-1").is_none());
        assert_eq!(list(&base), vec!["2026-12-22-10-00-00".to_owned()]);
        let _ = std::fs::remove_dir_all(&base);
    }
}

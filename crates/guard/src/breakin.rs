//! Break-in review inventory. Not scored; never claims clean or hacked.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use vps_ready::facts::Facts;
use vps_ready::sys::{Cmd, Fs, Runner};

use crate::sanitize;
use crate::untrusted::UntrustedText;

/// Whether a break-in list was collected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListStatus {
    /// Items were collected (may be empty when nothing matched).
    Ok,
    /// A tool or permission was missing; do not treat as empty.
    CouldNotList,
}

/// One inventory category for the owner to judge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakinList {
    /// Whether collection succeeded.
    pub status: ListStatus,
    /// Why collection failed, when status is could_not_list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Cleaned items (empty when none, or when could not list).
    pub items: Vec<UntrustedText>,
}

impl BreakinList {
    fn ok(items: Vec<UntrustedText>) -> Self {
        Self {
            status: ListStatus::Ok,
            reason: None,
            items,
        }
    }

    fn could_not(reason: impl Into<String>) -> Self {
        Self {
            status: ListStatus::CouldNotList,
            reason: Some(reason.into()),
            items: Vec::new(),
        }
    }
}

/// Items gathered for the owner to review (not findings, not scored).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakinReview {
    /// Local user accounts with a login shell.
    pub users: BreakinList,
    /// SSH authorized_keys fingerprints only.
    pub ssh_key_fingerprints: BreakinList,
    /// Scheduled job paths.
    pub scheduled_jobs: BreakinList,
    /// Running service unit names.
    pub services: BreakinList,
    /// Listening programs.
    pub listeners: BreakinList,
}

impl Default for BreakinList {
    fn default() -> Self {
        Self::ok(Vec::new())
    }
}

/// Collects review items only — no Guard findings and no score impact.
#[must_use]
pub fn collect(fs: &dyn Fs, runner: &dyn Runner, facts: &Facts) -> BreakinReview {
    BreakinReview {
        users: list_users(fs),
        ssh_key_fingerprints: list_key_fingerprints(fs, runner),
        scheduled_jobs: list_jobs(fs),
        services: list_services(runner),
        listeners: list_listeners(facts),
    }
}

fn list_users(fs: &dyn Fs) -> BreakinList {
    let bytes = match fs.read(Path::new("/etc/passwd")) {
        Ok(b) => b,
        Err(_) => return BreakinList::could_not("could not list: /etc/passwd was unreadable"),
    };
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(&bytes).lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() < 7 {
            continue;
        }
        let name = parts[0];
        let shell = parts[6];
        if shell_is_nologin(shell) {
            continue;
        }
        out.push(UntrustedText::from_raw(name));
        if out.len() >= 50 {
            break;
        }
    }
    BreakinList::ok(out)
}

fn shell_is_nologin(shell: &str) -> bool {
    let base = Path::new(shell)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(shell);
    matches!(
        base,
        "nologin" | "false" | "sync" | "shutdown" | "halt"
    ) || shell.ends_with("/nologin")
        || shell.ends_with("/false")
}

fn list_key_fingerprints(fs: &dyn Fs, runner: &dyn Runner) -> BreakinList {
    let mut paths = Vec::new();
    paths.push(Path::new("/root/.ssh/authorized_keys").to_path_buf());
    match fs.read_dir(Path::new("/home")) {
        Ok(homes) => {
            for home in homes {
                paths.push(home.join(".ssh/authorized_keys"));
            }
        }
        Err(_) => {
            // /home missing is fine on minimal systems; still try root keys.
        }
    }
    let mut saw_file = false;
    let mut tried_keygen = false;
    let mut keygen_ok = false;
    let mut fps = BTreeSet::new();
    for path in paths {
        if !fs.exists(&path) {
            continue;
        }
        saw_file = true;
        tried_keygen = true;
        let cmd = Cmd::new("ssh-keygen")
            .arg("-lf")
            .arg(path.display().to_string());
        match runner.run(&cmd) {
            Ok(out) if out.ok() => {
                keygen_ok = true;
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    let cleaned = sanitize::clean(line.trim());
                    if !cleaned.is_empty() {
                        fps.insert(cleaned);
                    }
                    if fps.len() >= 40 {
                        break;
                    }
                }
            }
            Ok(_) | Err(_) => {}
        }
    }
    if saw_file && tried_keygen && !keygen_ok {
        return BreakinList::could_not(
            "could not list: ssh-keygen failed or is missing (fingerprints only)",
        );
    }
    BreakinList::ok(
        fps.into_iter()
            .map(|t| UntrustedText {
                text: t,
                untrusted: true,
            })
            .collect(),
    )
}

fn list_jobs(fs: &dyn Fs) -> BreakinList {
    let mut jobs = BTreeSet::new();
    let mut any_root = false;
    let roots = [
        "/etc/crontab",
        "/etc/cron.d",
        "/etc/cron.daily",
        "/etc/cron.hourly",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
        "/var/spool/cron/crontabs",
    ];
    for root in roots {
        let path = Path::new(root);
        if !fs.exists(path) {
            continue;
        }
        any_root = true;
        let meta = match fs.metadata(path) {
            Ok(m) => m,
            Err(_) => {
                return BreakinList::could_not(format!(
                    "could not list: metadata for {root} was unreadable"
                ));
            }
        };
        match meta.kind {
            vps_ready::sys::FileKind::File => {
                jobs.insert(sanitize::clean(root));
            }
            vps_ready::sys::FileKind::Dir => match fs.read_dir(path) {
                Ok(entries) => {
                    for entry in entries {
                        jobs.insert(sanitize::clean(&entry.display().to_string()));
                        if jobs.len() >= 40 {
                            break;
                        }
                    }
                }
                Err(_) => {
                    return BreakinList::could_not(format!(
                        "could not list: directory {root} was unreadable"
                    ));
                }
            },
            _ => {}
        }
        if jobs.len() >= 40 {
            break;
        }
    }
    if fs.exists(Path::new("/etc/systemd/system")) {
        any_root = true;
        match fs.read_dir(Path::new("/etc/systemd/system")) {
            Ok(entries) => {
                for entry in entries {
                    let name = entry.file_name().and_then(|n| n.to_str()).unwrap_or("");
                    if name.ends_with(".timer") {
                        jobs.insert(sanitize::clean(&entry.display().to_string()));
                    }
                    if jobs.len() >= 40 {
                        break;
                    }
                }
            }
            Err(_) => {
                return BreakinList::could_not(
                    "could not list: /etc/systemd/system was unreadable",
                );
            }
        }
    }
    if !any_root {
        return BreakinList::could_not(
            "could not list: no cron or timer paths were readable on this system",
        );
    }
    BreakinList::ok(
        jobs.into_iter()
            .map(|t| UntrustedText {
                text: t,
                untrusted: true,
            })
            .collect(),
    )
}

fn list_services(runner: &dyn Runner) -> BreakinList {
    let cmd = Cmd::new("systemctl")
        .arg("list-units")
        .arg("--type=service")
        .arg("--state=running")
        .arg("--no-legend")
        .arg("--no-pager");
    match runner.run(&cmd) {
        Ok(out) if out.ok() => {
            let mut services = Vec::new();
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let name = line.split_whitespace().next().unwrap_or("");
                if name.is_empty() {
                    continue;
                }
                services.push(UntrustedText::from_raw(name));
                if services.len() >= 60 {
                    break;
                }
            }
            BreakinList::ok(services)
        }
        Ok(out) => BreakinList::could_not(format!(
            "could not list: systemctl exited {}",
            out.status
        )),
        Err(_) => BreakinList::could_not("could not list: systemctl is missing or failed"),
    }
}

fn list_listeners(facts: &Facts) -> BreakinList {
    if facts
        .notices
        .iter()
        .any(|n| n.contains("listening sockets are unknown"))
        && facts.listeners.is_empty()
    {
        return BreakinList::could_not(
            "could not list: listening sockets are unknown (ss missing or failed)",
        );
    }
    let mut out = BTreeSet::new();
    for listener in &facts.listeners {
        let procs = if listener.processes.is_empty() {
            "?".to_owned()
        } else {
            listener
                .processes
                .iter()
                .map(|p| sanitize::clean(p))
                .collect::<Vec<_>>()
                .join("|")
        };
        out.insert(format!(
            "{}:{} {}",
            sanitize::clean(&listener.addr),
            listener.port,
            procs
        ));
        if out.len() >= 60 {
            break;
        }
    }
    BreakinList::ok(
        out.into_iter()
            .map(|t| UntrustedText {
                text: t,
                untrusted: true,
            })
            .collect(),
    )
}

//! Break-in review: unexpected users, SSH key fingerprints, jobs, services,
//! and listening programs. For the owner to judge — never claims clean or hacked.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use vps_ready::facts::Facts;
use vps_ready::sys::{Cmd, Fs, Runner};

use crate::finding::{Actor, GuardFinding, SeverityJson, Status};
use crate::label::Label;
use crate::sanitize;
use crate::untrusted::UntrustedText;

/// Items gathered for the owner to review.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakinReview {
    /// Local user accounts with a login shell (names cleaned).
    pub users: Vec<UntrustedText>,
    /// SSH authorized_keys fingerprints only (never the key material).
    pub ssh_key_fingerprints: Vec<UntrustedText>,
    /// Scheduled job paths or summaries.
    pub scheduled_jobs: Vec<UntrustedText>,
    /// Running service unit names.
    pub services: Vec<UntrustedText>,
    /// Listening programs (port + cleaned process name).
    pub listeners: Vec<UntrustedText>,
}

/// Collects review items and wraps them as Guard findings (Optional).
#[must_use]
pub fn check(fs: &dyn Fs, runner: &dyn Runner, facts: &Facts) -> (BreakinReview, Vec<GuardFinding>) {
    let mut review = BreakinReview::default();
    review.users = list_users(fs);
    review.ssh_key_fingerprints = list_key_fingerprints(fs, runner);
    review.scheduled_jobs = list_jobs(fs);
    review.services = list_services(runner);
    review.listeners = list_listeners(facts);

    let findings = vec![
        review_finding(
            "BRK-USER-001",
            "Review local users with a login shell",
            "These accounts can log in (names are untrusted). Confirm each one is \
             expected. Guard does not say whether the server was broken into.",
            &review.users,
        ),
        review_finding(
            "BRK-KEY-001",
            "Review SSH authorized key fingerprints",
            "Fingerprints only — key material is never printed. Confirm each key \
             belongs to someone you trust.",
            &review.ssh_key_fingerprints,
        ),
        review_finding(
            "BRK-JOB-001",
            "Review scheduled jobs",
            "Cron and timer paths found for review. Unexpected jobs deserve a look; \
             this list alone does not prove a break-in.",
            &review.scheduled_jobs,
        ),
        review_finding(
            "BRK-SVC-001",
            "Review running services",
            "Service unit names currently active. Compare with what you expect on \
             this server.",
            &review.services,
        ),
        review_finding(
            "BRK-LISTEN-001",
            "Review listening programs",
            "Programs holding ports (names untrusted). Match them to your apps; \
             Guard does not declare the host clean or compromised.",
            &review.listeners,
        ),
    ];
    (review, findings)
}

fn review_finding(
    id: &str,
    title: &str,
    explanation: &str,
    items: &[UntrustedText],
) -> GuardFinding {
    // Inventory only: listing accounts or keys is not a fail. The owner judges.
    // Never claim the server is clean or hacked.
    if items.is_empty() {
        return GuardFinding {
            id: id.into(),
            status: Status::Pass,
            severity: SeverityJson::Low,
            label: Label::Optional,
            title: title.into(),
            explanation: format!(
                "{explanation} Nothing was listed in this category on this scan. \
                 That is not a clean bill of health."
            ),
            fix_id: None,
            next_step: Actor::Owner,
            detail: None,
        };
    }
    let joined = items
        .iter()
        .map(|u| u.text.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    GuardFinding {
        id: id.into(),
        status: Status::Pass,
        severity: SeverityJson::Low,
        label: Label::Optional,
        title: title.into(),
        explanation: format!(
            "{explanation} Items for the owner to judge (not a verdict): {}.",
            sanitize::clean(&joined)
        ),
        fix_id: None,
        next_step: Actor::Owner,
        detail: Some(UntrustedText::from_raw(&joined)),
    }
}

fn list_users(fs: &dyn Fs) -> Vec<UntrustedText> {
    let Ok(bytes) = fs.read(Path::new("/etc/passwd")) else {
        return Vec::new();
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
    out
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

fn list_key_fingerprints(fs: &dyn Fs, runner: &dyn Runner) -> Vec<UntrustedText> {
    let mut paths = Vec::new();
    // Root
    paths.push(Path::new("/root/.ssh/authorized_keys").to_path_buf());
    // Home directories
    if let Ok(homes) = fs.read_dir(Path::new("/home")) {
        for home in homes {
            paths.push(home.join(".ssh/authorized_keys"));
        }
    }
    let mut fps = BTreeSet::new();
    for path in paths {
        if !fs.exists(&path) {
            continue;
        }
        // ssh-keygen -lf prints fingerprints; never dump the file contents.
        let cmd = Cmd::new("ssh-keygen")
            .arg("-lf")
            .arg(path.display().to_string());
        let Ok(out) = runner.run(&cmd) else {
            continue;
        };
        if !out.ok() {
            continue;
        }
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
    fps.into_iter().map(|t| UntrustedText { text: t, untrusted: true }).collect()
}

fn list_jobs(fs: &dyn Fs) -> Vec<UntrustedText> {
    let mut jobs = BTreeSet::new();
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
        let meta = match fs.metadata(path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        match meta.kind {
            vps_ready::sys::FileKind::File => {
                jobs.insert(sanitize::clean(root));
            }
            vps_ready::sys::FileKind::Dir => {
                if let Ok(entries) = fs.read_dir(path) {
                    for entry in entries {
                        jobs.insert(sanitize::clean(&entry.display().to_string()));
                        if jobs.len() >= 40 {
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
        if jobs.len() >= 40 {
            break;
        }
    }
    // systemd timers via path presence
    if fs.exists(Path::new("/etc/systemd/system"))
        && let Ok(entries) = fs.read_dir(Path::new("/etc/systemd/system"))
    {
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
    jobs.into_iter()
        .map(|t| UntrustedText {
            text: t,
            untrusted: true,
        })
        .collect()
}

fn list_services(runner: &dyn Runner) -> Vec<UntrustedText> {
    let cmd = Cmd::new("systemctl")
        .arg("list-units")
        .arg("--type=service")
        .arg("--state=running")
        .arg("--no-legend")
        .arg("--no-pager");
    let Ok(out) = runner.run(&cmd) else {
        return Vec::new();
    };
    if !out.ok() {
        return Vec::new();
    }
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
    services
}

fn list_listeners(facts: &Facts) -> Vec<UntrustedText> {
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
    out.into_iter()
        .map(|t| UntrustedText {
            text: t,
            untrusted: true,
        })
        .collect()
}

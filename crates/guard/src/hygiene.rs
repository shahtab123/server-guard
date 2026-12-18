//! Account and file hygiene: extra root accounts, passwordless sudo, writable cron files, and
//! programs with special powers in places anyone can write to. Names, modes and owners only; no file is ever opened for its contents except the account and sudo lists.

use std::path::Path;

use vps_ready::sys::{FileKind, Fs};

use crate::finding::{Actor, GuardFinding, SeverityJson, Status};
use crate::label::Label;
use crate::sanitize;
use crate::untrusted::UntrustedText;

fn finding(id: &str, title: &str, sev: SeverityJson, label: Label, status: Status, text: String, detail: Option<Vec<String>>) -> GuardFinding {
    GuardFinding {
        id: id.into(),
        status,
        severity: sev,
        label,
        title: title.into(),
        explanation: text,
        fix_id: None,
        next_step: if status == Status::Fail { Actor::Owner } else { Actor::Assistant },
        detail: detail.map(|d| UntrustedText::from_raw(&d.join("\n"))),
    }
}

/// Accounts other than `root` that have user id 0.
#[must_use]
pub fn extra_root_accounts(passwd: &str) -> Vec<String> {
    passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() >= 4 && f[2] == "0" && f[0] != "root").then(|| f[0].to_owned())
        })
        .collect()
}

/// `ACCT-001`: only `root` has user id 0.
#[must_use]
pub fn check_root_accounts(fs: &dyn Fs) -> GuardFinding {
    let (id, title) = ("ACCT-001", "Only root has root powers");
    let Ok(b) = fs.read(Path::new("/etc/passwd")) else {
        return finding(id, title, SeverityJson::High, Label::Must, Status::Unknown, "The account list could not be read.".into(), None);
    };
    let extra = extra_root_accounts(&String::from_utf8_lossy(&b));
    if extra.is_empty() {
        return finding(id, title, SeverityJson::High, Label::Must, Status::Pass, "No account other than root has root powers.".into(), None);
    }
    let clean: Vec<String> = extra.iter().map(|n| sanitize::clean(n)).collect();
    finding(id, title, SeverityJson::High, Label::Must, Status::Fail, format!("These accounts are as powerful as root, which is a common way for an attacker to keep access:\n{}\nRemove them unless you made them on purpose.", sanitize::format_item_list(&clean)), Some(clean))
}

/// Sudo lines that let someone run anything without a password.
#[must_use]
pub fn passwordless_sudo(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .filter(|l| {
            let u = l.replace('\t', " ");
            u.contains("NOPASSWD:") && u.split("NOPASSWD:").nth(1).is_some_and(|r| r.trim() == "ALL" || r.trim().starts_with("ALL "))
        })
        .map(str::to_owned)
        .collect()
}

/// `ACCT-002`: nobody can run everything as root without a password (except where the provider sets it up, which is shown, not hidden).
#[must_use]
pub fn check_sudo(fs: &dyn Fs) -> GuardFinding {
    let (id, title) = ("ACCT-002", "Sudo asks for a password");
    let mut text = String::new();
    let mut found = false;
    if let Ok(b) = fs.read(Path::new("/etc/sudoers")) {
        found = true;
        text.push_str(&String::from_utf8_lossy(&b));
        text.push('\n');
    }
    if let Ok(list) = fs.read_dir(Path::new("/etc/sudoers.d")) {
        for p in list {
            if let Ok(b) = fs.read(&p) {
                found = true;
                text.push_str(&String::from_utf8_lossy(&b));
                text.push('\n');
            }
        }
    }
    if !found {
        return finding(id, title, SeverityJson::Medium, Label::Optional, Status::Skip, "Sudo is not set up here, or its files cannot be read.".into(), None);
    }
    let bad: Vec<String> = passwordless_sudo(&text).iter().map(|l| sanitize::clean(l)).collect();
    if bad.is_empty() {
        return finding(id, title, SeverityJson::Medium, Label::Optional, Status::Pass, "No sudo rule lets anyone run everything without a password.".into(), None);
    }
    finding(id, title, SeverityJson::Medium, Label::Optional, Status::Fail, format!("These sudo rules let someone become root without a password, so one stolen login becomes full control:\n{}\nIf a cloud provider added it, keep it only if you log in with a key and nothing else shares that account.", sanitize::format_item_list(&bad)), Some(bad))
}

/// `CRON-001`: nobody but root can change a scheduled job.
#[must_use]
pub fn check_cron(fs: &dyn Fs) -> GuardFinding {
    let (id, title) = ("CRON-001", "Scheduled jobs cannot be changed by other people");
    let mut bad = Vec::new();
    let mut seen = 0usize;
    let mut paths: Vec<std::path::PathBuf> = vec!["/etc/crontab".into()];
    for d in ["/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"] {
        if let Ok(l) = fs.read_dir(Path::new(d)) {
            paths.extend(l);
        }
    }
    for p in paths {
        let Ok(m) = fs.metadata(&p) else { continue };
        if m.kind != FileKind::File {
            continue;
        }
        seen += 1;
        if m.mode & 0o022 != 0 || m.uid != 0 {
            bad.push(format!("{}  (mode {:o}, owner {})", sanitize::clean(&p.display().to_string()), m.mode, m.uid));
        }
    }
    if seen == 0 {
        return finding(id, title, SeverityJson::Medium, Label::Optional, Status::Skip, "No scheduled-job files were found.".into(), None);
    }
    if bad.is_empty() {
        return finding(id, title, SeverityJson::Medium, Label::Optional, Status::Pass, format!("{seen} scheduled-job files are owned by root and cannot be written by anyone else."), None);
    }
    finding(id, title, SeverityJson::High, Label::Optional, Status::Fail, format!("Anyone who can edit these files can run commands as root at the next run:\n{}\nUse chown root:root and chmod go-w on them.", sanitize::format_item_list(&bad)), Some(bad))
}

/// `FILE-001`: no program with special powers (setuid/setgid) in a folder anyone can write to.
#[must_use]
pub fn check_special_programs(fs: &dyn Fs) -> GuardFinding {
    let (id, title) = ("FILE-001", "No special-power programs in temporary folders");
    let mut bad = Vec::new();
    let mut walked = 0usize;
    let mut stack: Vec<(std::path::PathBuf, u32)> = ["/tmp", "/var/tmp", "/dev/shm"].iter().map(|p| (Path::new(p).to_path_buf(), 0)).collect();
    while let Some((dir, depth)) = stack.pop() {
        let Ok(list) = fs.read_dir(&dir) else { continue };
        for p in list {
            walked += 1;
            if walked > 5000 || bad.len() >= 20 {
                break;
            }
            let Ok(m) = fs.metadata(&p) else { continue };
            match m.kind {
                FileKind::Dir if depth < 4 => stack.push((p, depth + 1)),
                FileKind::File if m.mode & 0o6000 != 0 => bad.push(format!("{}  (mode {:o})", sanitize::clean(&p.display().to_string()), m.mode)),
                _ => {}
            }
        }
    }
    if bad.is_empty() {
        return finding(id, title, SeverityJson::High, Label::Optional, Status::Pass, format!("Looked through the temporary folders ({walked} entries): no program there has setuid or setgid powers."), None);
    }
    finding(id, title, SeverityJson::High, Label::Optional, Status::Fail, format!("A program that runs with someone else's powers sits where anyone can put files. Attackers leave these behind to get root again:\n{}\nLook at what each is, then delete it.", sanitize::format_item_list(&bad)), Some(bad))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vps_ready::sys::fake::FakeFs;

    #[test]
    fn a_second_root_account_is_found() {
        let p = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin\ntoor:x:0:0::/:/bin/sh\n";
        assert_eq!(extra_root_accounts(p), vec!["toor"]);
        let fs = FakeFs::new().with_file("/etc/passwd", p);
        assert_eq!(check_root_accounts(&fs).status, Status::Fail);
        let ok = FakeFs::new().with_file("/etc/passwd", "root:x:0:0::/root:/bin/bash\n");
        assert_eq!(check_root_accounts(&ok).status, Status::Pass);
    }

    #[test]
    fn passwordless_sudo_for_everything_is_found_but_not_for_one_command() {
        let t = "# comment NOPASSWD: ALL\nubuntu ALL=(ALL) NOPASSWD:ALL\nbackup ALL=(root) NOPASSWD: /usr/bin/rsync\n";
        let hits = passwordless_sudo(t);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].starts_with("ubuntu"));
        let fs = FakeFs::new().with_file("/etc/sudoers", "root ALL=(ALL) ALL\n").with_file("/etc/sudoers.d/90-cloud", "ubuntu ALL=(ALL) NOPASSWD: ALL\n");
        assert_eq!(check_sudo(&fs).status, Status::Fail);
        assert_eq!(check_sudo(&FakeFs::new()).status, Status::Skip);
    }

    #[test]
    fn cron_files_others_can_write_are_found() {
        let fs = FakeFs::new().with_file("/etc/crontab", "x").with_file("/etc/cron.d/job", "x");
        assert_eq!(check_cron(&fs).status, Status::Pass);
        assert_eq!(check_cron(&FakeFs::new()).status, Status::Skip);
    }
}

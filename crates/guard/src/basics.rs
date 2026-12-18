//! Basic health checks that matter after a break-in or before one: system still supported, restart pending,
//! old remote-login programs installed, logs that survive, clock in sync. All read-only.

use std::path::Path;
use std::time::Duration;

use vps_ready::sys::{Cmd, Fs, Runner};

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

/// `(id, major version)` from `/etc/os-release` text.
#[must_use]
pub fn os_release(text: &str) -> Option<(String, u32)> {
    let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(&format!("{k}=")).map(|v| v.trim().trim_matches('"').to_owned()));
    let id = get("ID")?;
    let major = get("VERSION_ID")?.split('.').next()?.parse().ok()?;
    Some((id, major))
}

/// Whether the system no longer gets free security updates (Debian 11 and older, Ubuntu 20.04 and older).
#[must_use]
pub fn out_of_support(id: &str, major: u32) -> bool {
    match id {
        "debian" => major <= 11,
        "ubuntu" => major <= 20,
        _ => false,
    }
}

/// `OS-001`: the system still receives security updates.
#[must_use]
pub fn check_supported(fs: &dyn Fs) -> GuardFinding {
    let (id, title) = ("OS-001", "The system still receives security updates");
    let Ok(b) = fs.read(Path::new("/etc/os-release")) else {
        return finding(id, title, SeverityJson::High, Label::Must, Status::Skip, "The system version could not be read.".into(), None);
    };
    match os_release(&String::from_utf8_lossy(&b)) {
        Some((d, v)) if out_of_support(&d, v) => finding(id, title, SeverityJson::High, Label::Must, Status::Fail, format!("This is {} {v}, which no longer gets free security updates. New holes found in it stay open. Move to a newer release.", sanitize::clean(&d)), None),
        Some(_) => finding(id, title, SeverityJson::High, Label::Must, Status::Pass, "This system version still gets security updates.".into(), None),
        None => finding(id, title, SeverityJson::High, Label::Must, Status::Unknown, "The system version was not recognised.".into(), None),
    }
}

/// `UPD-003`: no restart is waiting (updates to the core of the system only work after one).
#[must_use]
pub fn check_reboot(fs: &dyn Fs) -> GuardFinding {
    let (id, title) = ("UPD-003", "No restart is waiting for an update");
    if fs.exists(Path::new("/run/reboot-required")) || fs.exists(Path::new("/var/run/reboot-required")) {
        finding(id, title, SeverityJson::Medium, Label::Optional, Status::Fail, "Updates were installed that only take effect after a restart, so the old, weaker program is still running. Restart at a quiet time.".into(), None)
    } else {
        finding(id, title, SeverityJson::Medium, Label::Optional, Status::Pass, "No restart is waiting.".into(), None)
    }
}

const OLD_SERVICES: &[(&str, &str)] = &[
    ("/usr/sbin/telnetd", "telnet server (passwords sent in the clear)"),
    ("/usr/sbin/in.telnetd", "telnet server (passwords sent in the clear)"),
    ("/usr/sbin/in.rshd", "rsh server (no real login security)"),
    ("/usr/sbin/rshd", "rsh server (no real login security)"),
    ("/usr/sbin/in.rlogind", "rlogin server (no real login security)"),
    ("/usr/sbin/in.tftpd", "tftp server (files served with no login)"),
    ("/usr/sbin/ypserv", "NIS server (shares account data over the network)"),
];

/// `SVC-001`: no old, unencrypted remote-login programs are installed.
#[must_use]
pub fn check_old_services(fs: &dyn Fs) -> GuardFinding {
    let (id, title) = ("SVC-001", "No old unencrypted login programs are installed");
    let mut found: Vec<String> = OLD_SERVICES.iter().filter(|(p, _)| fs.exists(Path::new(p))).map(|(p, w)| format!("{p}: {w}")).collect();
    found.dedup_by(|a, b| a.split(':').nth(1) == b.split(':').nth(1));
    if found.is_empty() {
        finding(id, title, SeverityJson::Medium, Label::Optional, Status::Pass, "No old telnet, rsh, tftp or NIS servers are installed.".into(), None)
    } else {
        finding(id, title, SeverityJson::Medium, Label::Optional, Status::Fail, format!("These programs are installed and are unsafe on a public server:\n{}\nRemove them unless you need them.", sanitize::format_item_list(&found)), Some(found))
    }
}

/// `LOG-001`: login records are kept somewhere that survives a restart.
#[must_use]
pub fn check_logs(fs: &dyn Fs) -> GuardFinding {
    let (id, title) = ("LOG-001", "Login records are kept");
    let has = |p: &str| fs.metadata(Path::new(p)).is_ok_and(|m| m.len > 0);
    if has("/var/log/auth.log") || has("/var/log/secure") || fs.exists(Path::new("/var/log/journal")) {
        finding(id, title, SeverityJson::Medium, Label::Optional, Status::Pass, "Login records are kept on disk.".into(), None)
    } else {
        finding(id, title, SeverityJson::Medium, Label::Optional, Status::Fail, "No login records were found on disk. After a break-in there would be nothing to show who got in or when. Turn on a saved system journal (create /var/log/journal and restart systemd-journald) or install rsyslog.".into(), None)
    }
}

/// `TIME-001`: the clock is kept in step with the internet (logs and certificates depend on it).
#[must_use]
pub fn check_time(runner: &dyn Runner) -> GuardFinding {
    let (id, title) = ("TIME-001", "The clock is kept correct automatically");
    let Ok(o) = runner.run(&Cmd::new("timedatectl").args(["show", "-p", "NTPSynchronized", "--value"]).timeout(Duration::from_secs(10))) else {
        return finding(id, title, SeverityJson::Low, Label::Optional, Status::Skip, "The clock status could not be read here.".into(), None);
    };
    match String::from_utf8_lossy(&o.stdout).trim() {
        "yes" => finding(id, title, SeverityJson::Low, Label::Optional, Status::Pass, "The clock is in sync.".into(), None),
        "no" => finding(id, title, SeverityJson::Low, Label::Optional, Status::Fail, "The clock is not kept in sync. Wrong times make logs useless for an investigation and can break certificates. Turn on time sync (sudo timedatectl set-ntp true).".into(), None),
        _ => finding(id, title, SeverityJson::Low, Label::Optional, Status::Skip, "The clock status could not be read here.".into(), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vps_ready::sys::fake::{FakeFs, FakeRunner};
    use vps_ready::sys::Output;

    #[test]
    fn old_releases_fail_and_current_ones_pass() {
        let os = |s: &str| FakeFs::new().with_file("/etc/os-release", s);
        assert_eq!(check_supported(&os("ID=debian\nVERSION_ID=\"11\"\n")).status, Status::Fail);
        assert_eq!(check_supported(&os("ID=ubuntu\nVERSION_ID=\"20.04\"\n")).status, Status::Fail);
        assert_eq!(check_supported(&os("ID=ubuntu\nVERSION_ID=\"24.04\"\n")).status, Status::Pass);
        assert_eq!(check_supported(&os("ID=debian\nVERSION_ID=\"13\"\n")).status, Status::Pass);
        assert_eq!(check_supported(&os("ID=alpine\nVERSION_ID=\"3.19.1\"\n")).status, Status::Pass);
        assert_eq!(check_supported(&os("nonsense")).status, Status::Unknown);
        assert_eq!(check_supported(&FakeFs::new()).status, Status::Skip);
    }

    #[test]
    fn restart_old_services_and_logs() {
        assert_eq!(check_reboot(&FakeFs::new().with_file("/run/reboot-required", "")).status, Status::Fail);
        assert_eq!(check_reboot(&FakeFs::new()).status, Status::Pass);
        assert_eq!(check_old_services(&FakeFs::new().with_file("/usr/sbin/telnetd", "x")).status, Status::Fail);
        assert_eq!(check_old_services(&FakeFs::new()).status, Status::Pass);
        assert_eq!(check_logs(&FakeFs::new()).status, Status::Fail);
        assert_eq!(check_logs(&FakeFs::new().with_file("/var/log/auth.log", "Jan 1 sshd\n")).status, Status::Pass);
        assert_eq!(check_logs(&FakeFs::new().with_file("/var/log/auth.log", "")).status, Status::Fail);
    }

    #[test]
    fn clock_status() {
        let say = |s: &str| FakeRunner::new().on("timedatectl", ["show"], Output { status: 0, stdout: s.as_bytes().to_vec(), stderr: vec![] });
        assert_eq!(check_time(&say("yes\n")).status, Status::Pass);
        assert_eq!(check_time(&say("no\n")).status, Status::Fail);
        assert_eq!(check_time(&FakeRunner::new()).status, Status::Skip);
    }
}

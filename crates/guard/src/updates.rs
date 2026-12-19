//! Updates page: what is out of date on this server, security fixes first.
//!
//! Guard never updates itself and never contacts an outside site on its own. It reads what apt
//! already knows (the lists the system downloaded), and only the owner's button runs `apt-get update`
//! or an add-on update. Nothing about this server is sent anywhere by Guard.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::sanitize;

const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const MAX_PENDING: usize = 200;

/// One package with a newer version waiting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    /// Package name.
    pub name: String,
    /// Installed version, if any.
    pub from: String,
    /// New version.
    pub to: String,
    /// Comes from the distribution's security repository.
    pub security: bool,
}

/// An add-on's version state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddonVersion {
    /// Installed version.
    pub installed: String,
    /// Newest version the repository offers.
    pub candidate: String,
    /// Versions to go back to, as `package=version`; empty if none is recorded.
    pub previous: Vec<String>,
}

/// Everything the Updates page shows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Guard's own version.
    pub guard: String,
    /// Packages waiting, security first.
    pub pending: Vec<Pending>,
    /// More than shown.
    pub truncated: bool,
    /// A restart is needed for an update already installed.
    pub reboot: bool,
    /// Days since the package lists were refreshed, if known.
    pub list_age_days: Option<u64>,
    /// CrowdSec, when installed.
    pub crowdsec: Option<AddonVersion>,
    /// apt could be read at all (Debian and Ubuntu).
    pub apt: bool,
}

/// Reads `apt-get -s upgrade` output. Only `Inst` lines matter.
#[must_use]
pub fn parse_simulation(text: &str) -> Vec<Pending> {
    let mut out: Vec<Pending> = text
        .lines()
        .filter_map(|l| {
            let rest = l.strip_prefix("Inst ")?;
            let (name, rest) = rest.split_once(' ')?;
            let from = rest
                .strip_prefix('[')
                .and_then(|r| r.split_once(']'))
                .map(|(v, _)| v.to_owned())
                .unwrap_or_default();
            let after = rest.split_once('(')?.1;
            let (inside, _) = after.split_once(')')?;
            let mut it = inside.split_whitespace();
            let to = it.next()?.to_owned();
            let suite: String = it.collect::<Vec<_>>().join(" ").to_ascii_lowercase();
            Some(Pending {
                name: sanitize::clean(name),
                from: sanitize::clean(&from),
                to: sanitize::clean(&to),
                security: suite.contains("security"),
            })
        })
        .collect();
    out.sort_by(|a, b| {
        b.security
            .cmp(&a.security)
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

/// `Installed:` and `Candidate:` from `apt-cache policy`. `(none)` becomes empty.
#[must_use]
pub fn parse_policy(text: &str) -> (String, String) {
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.trim().strip_prefix(k))
            .map(|v| v.trim().to_owned())
            .filter(|v| v != "(none)")
            .map(|v| sanitize::clean(&v))
            .unwrap_or_default()
    };
    (get("Installed:"), get("Candidate:"))
}

fn run(prog: &str, args: &[&str], secs: u64) -> Option<String> {
    run_full(prog, args, secs).map(|(_, t)| t)
}

/// Runs a fixed program; returns whether it succeeded and what it printed.
fn run_full(prog: &str, args: &[&str], secs: u64) -> Option<(bool, String)> {
    let path = SAFE_PATH
        .split(':')
        .map(|d| Path::new(d).join(prog))
        .find(|p| p.exists())?;
    let mut child = Command::new(path)
        .args(args)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .env("LANG", "C")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let start = Instant::now();
    loop {
        if child.try_wait().ok()?.is_some() {
            let out = child.wait_with_output().ok()?;
            return Some((
                out.status.success(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            ));
        }
        if start.elapsed() > Duration::from_secs(secs) {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// `package=version` for each of these packages that is installed.
#[must_use]
pub fn installed_versions(names: &[&str]) -> Vec<String> {
    names
        .iter()
        .filter_map(|n| {
            let out = run("dpkg-query", &["-W", "-f=${Version}", n], 20)?;
            let v = out.trim();
            (!v.is_empty()).then(|| format!("{n}={v}"))
        })
        .collect()
}

fn list_age_days() -> Option<u64> {
    let stamp = Path::new("/var/lib/apt/periodic/update-success-stamp");
    let lists = Path::new("/var/lib/apt/lists");
    let t = std::fs::metadata(stamp)
        .and_then(|m| m.modified())
        .or_else(|_| std::fs::metadata(lists).and_then(|m| m.modified()))
        .ok()?;
    Some(
        std::time::SystemTime::now()
            .duration_since(t)
            .ok()?
            .as_secs()
            / 86_400,
    )
}

/// Reads the state. Changes nothing and contacts nothing.
#[must_use]
pub fn status() -> Status {
    let mut st = Status {
        guard: env!("CARGO_PKG_VERSION").to_owned(),
        ..Status::default()
    };
    let Some(sim) = run(
        "apt-get",
        &["-s", "-o", "Debug::NoLocking=1", "upgrade"],
        60,
    ) else {
        return st;
    };
    st.apt = true;
    let mut pending = parse_simulation(&sim);
    if pending.len() > MAX_PENDING {
        pending.truncate(MAX_PENDING);
        st.truncated = true;
    }
    st.pending = pending;
    st.reboot = Path::new("/var/run/reboot-required").exists()
        || Path::new("/run/reboot-required").exists();
    st.list_age_days = list_age_days();
    if Path::new("/usr/bin/cscli").exists() {
        let (installed, candidate) = run("apt-cache", &["policy", "crowdsec"], 20)
            .map(|t| parse_policy(&t))
            .unwrap_or_default();
        let prev = std::fs::read_to_string(Path::new(crate::addons::DIR).join("crowdsec.prev"))
            .unwrap_or_default();
        st.crowdsec = Some(AddonVersion {
            installed,
            candidate,
            previous: crate::addons::parse_prev(
                &prev,
                &["crowdsec", "crowdsec-firewall-bouncer-nftables"],
            ),
        });
    }
    st
}

/// `guard updates status | refresh`. Needs root.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["status"] => {
            println!("{}", serde_json::to_string(&status())?);
            Ok(0)
        }
        ["refresh"] => {
            if let Some(m) = crate::offline::refusal("refresh the package lists") {
                println!("{m}");
                return Ok(1);
            }
            match run_full(
                "apt-get",
                &["-o", "DPkg::Lock::Timeout=60", "-q", "update"],
                150,
            ) {
                Some((true, _)) => {
                    println!("The package lists were refreshed.");
                    Ok(0)
                }
                _ => {
                    println!(
                        "The package lists could not be refreshed (no network, or apt is busy)."
                    );
                    Ok(1)
                }
            }
        }
        _ => anyhow::bail!("usage: guard updates status | refresh"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulation_is_parsed_and_security_comes_first() {
        let text = "Reading package lists...\n\
Inst vim [2:9.0.1378-2] (2:9.0.1378-2+deb12u2 Debian:12.5/stable [amd64])\n\
Inst libc6 [2.36-9+deb12u3] (2.36-9+deb12u4 Debian-Security:12/stable-security [amd64])\n\
Inst openssl [3.0.11-1] (3.0.13-1 Ubuntu:24.04/noble-security, Ubuntu:24.04/noble-updates [amd64])\n\
Conf libc6 (2.36-9+deb12u4 Debian-Security:12/stable-security [amd64])\n\
Inst newpkg (1.0 Debian:12/stable [amd64])\n";
        let p = parse_simulation(text);
        assert_eq!(p.len(), 4);
        assert!(
            p[0].security && p[1].security && !p[2].security && !p[3].security,
            "security first"
        );
        assert_eq!(p[0].name, "libc6");
        assert_eq!(
            (p[0].from.as_str(), p[0].to.as_str()),
            ("2.36-9+deb12u3", "2.36-9+deb12u4")
        );
        assert_eq!(p[3].name, "vim");
        let np = p.iter().find(|x| x.name == "newpkg").unwrap();
        assert!(np.from.is_empty() && np.to == "1.0");
    }

    #[test]
    fn policy_is_read_and_none_is_empty() {
        let (i, c) =
            parse_policy("crowdsec:\n  Installed: 1.6.2\n  Candidate: 1.6.4\n  Version table:\n");
        assert_eq!((i.as_str(), c.as_str()), ("1.6.2", "1.6.4"));
        let (i, c) = parse_policy("x:\n  Installed: (none)\n  Candidate: 2\n");
        assert!(i.is_empty() && c == "2");
    }

    #[test]
    fn hostile_text_is_cleaned() {
        let p = parse_simulation(
            "Inst ev\u{1b}[31mil [1] (2 Debian-Security:12/stable-security [amd64])\n",
        );
        assert!(!p.is_empty() && !p[0].name.contains('\u{1b}'));
    }
}

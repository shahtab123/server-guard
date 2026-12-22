//! `guard panic`: when you think the server is hacked.
//!
//! `evidence` saves what an investigator needs (programs, connections, users, keys, jobs, logins) in a private
//! folder, changing nothing. `lock` then closes every incoming connection except your own address, using one
//! separate firewall table that `undo` deletes and a reboot also clears. A hacked server should be rebuilt,
//! not cleaned: copy the evidence off, then rebuild from a clean image.

use std::io::{Read as _, Write as _};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::sanitize;

/// Where evidence folders go (root only).
pub const EVIDENCE_DIR: &str = "/var/lib/guard/evidence";
const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const TABLE: &str = "guard_panic";
/// Changes every time the server is locked, so an old self-unlock timer cannot undo a newer lock.
const GEN_FILE: &str = "/var/lib/guard/panic-gen";

/// What to run to collect evidence: file name, program, arguments.
const COMMANDS: &[(&str, &str, &[&str])] = &[
    (
        "processes.txt",
        "ps",
        &["-eo", "pid,ppid,user,lstart,args", "--forest"],
    ),
    ("connections.txt", "ss", &["-tupan"]),
    ("listening.txt", "ss", &["-tulpn"]),
    ("logged-in.txt", "who", &["-a"]),
    ("last-logins.txt", "last", &["-n", "60", "-a"]),
    (
        "services-running.txt",
        "systemctl",
        &[
            "list-units",
            "--type=service",
            "--state=running",
            "--no-pager",
        ],
    ),
    (
        "timers.txt",
        "systemctl",
        &["list-timers", "--all", "--no-pager"],
    ),
    (
        "ssh-log.txt",
        "journalctl",
        &["-u", "ssh", "-u", "sshd", "-n", "400", "--no-pager"],
    ),
    ("firewall.txt", "nft", &["list", "ruleset"]),
    ("kernel-modules.txt", "lsmod", &[]),
];

fn find_tool(name: &str) -> Option<PathBuf> {
    SAFE_PATH
        .split(':')
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file())
}

/// Runs a program with a time limit and returns its output as text (stdout then stderr).
pub(crate) fn capture(prog: &str, args: &[&str], secs: u64) -> String {
    let Some(path) = find_tool(prog) else {
        return format!("({prog} is not installed)\n");
    };
    let spawned = Command::new(path)
        .args(args)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = spawned else {
        return format!("({prog} could not start)\n");
    };
    let mut out = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut s = Vec::new();
        if let Some(o) = out.as_mut() {
            let _ = std::io::Read::take(o, 4_000_000).read_to_end(&mut s);
        }
        s
    });
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => break,
            Ok(None) if started.elapsed() > Duration::from_secs(secs) => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    String::from_utf8_lossy(&reader.join().unwrap_or_default()).into_owned()
}

pub(crate) fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?
        .write_all(text.as_bytes())
}

/// Files read as they are: accounts and every authorized_keys file.
fn key_and_account_files() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = [
        "/etc/passwd",
        "/etc/group",
        "/etc/sudoers",
        "/etc/crontab",
        "/root/.ssh/authorized_keys",
        "/etc/ssh/sshd_config",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    for dir in ["/etc/sudoers.d", "/etc/cron.d", "/etc/ssh/sshd_config.d"] {
        if let Ok(rd) = std::fs::read_dir(dir) {
            let mut names: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            names.sort();
            v.extend(names);
        }
    }
    if let Ok(rd) = std::fs::read_dir("/home") {
        let mut homes: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        homes.sort();
        v.extend(homes.into_iter().map(|h| h.join(".ssh/authorized_keys")));
    }
    v
}

fn config_dump() -> String {
    let mut s = String::new();
    for p in key_and_account_files() {
        // Plain files only: a symlink could point anywhere.
        let Ok(md) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !md.is_file() || md.len() > 1_000_000 {
            continue;
        }
        s.push_str(&format!(
            "===== {} =====\n{}\n",
            sanitize::clean(&p.to_string_lossy()),
            std::fs::read_to_string(&p).unwrap_or_default()
        ));
    }
    s
}

/// Saves the evidence into a new private folder and returns its path.
pub fn evidence(base: &Path, now: SystemTime) -> std::io::Result<PathBuf> {
    let secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let dir = base.join(crate::rescue::format_unix(secs).replace([' ', ':'], "-"));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    for (name, prog, args) in COMMANDS {
        write_private(&dir.join(name), &capture(prog, args, 20))?;
    }
    write_private(&dir.join("accounts-keys-config.txt"), &config_dump())?;
    write_private(
        &dir.join("README.txt"),
        "Saved by guard panic. These files are a copy of what the server showed at that moment.\nCopy this folder to another computer. Do not trust anything on this server any more: rebuild it from a clean image.\n",
    )?;
    Ok(dir)
}

/// The nft script that allows only `ip` to reach `port`. Deleting the table removes it again.
pub fn lock_rules(ip: IpAddr, port: u16) -> String {
    let kw = if ip.is_ipv6() { "ip6" } else { "ip" };
    format!(
        "add table inet {TABLE}\n\
         add chain inet {TABLE} input {{ type filter hook input priority -300; policy accept; }}\n\
         add rule inet {TABLE} input ct state established,related accept\n\
         add rule inet {TABLE} input iif lo accept\n\
         add rule inet {TABLE} input {kw} saddr {ip} tcp dport {port} accept\n\
         add rule inet {TABLE} input drop\n"
    )
}

pub(crate) fn nft(script: Option<&str>, args: &[&str]) -> Result<(), String> {
    let path = find_tool("nft")
        .ok_or("nft (the firewall tool) is not installed, so Guard cannot lock the server")?;
    let mut child = Command::new(path)
        .args(args)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .stdin(if script.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let (Some(text), Some(mut si)) = (script, child.stdin.take()) {
        si.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(sanitize::clean(
            String::from_utf8_lossy(&out.stderr)
                .lines()
                .next()
                .unwrap_or("nft failed"),
        ))
    }
}

/// Closes everything except `ip` to `port`. Refuses to add the table twice.
pub fn lock(ip: IpAddr, port: u16) -> Result<(), String> {
    if ip.is_unspecified() || ip.is_multicast() {
        return Err("Give your own computer's address, not a wildcard.".into());
    }
    if port == 0 {
        return Err("The SSH port cannot be 0.".into());
    }
    if nft(None, &["list", "table", "inet", TABLE]).is_ok() {
        return Err("The server is already locked. Run guard panic undo to open it again.".into());
    }
    nft(Some(&lock_rules(ip, port)), &["-f", "-"])
}

/// Removes the lock.
pub fn undo() -> Result<(), String> {
    nft(None, &["list", "table", "inet", TABLE])
        .map_err(|_| "The server is not locked by Guard.".to_owned())?;
    nft(None, &["delete", "table", "inet", TABLE])
}

/// `sudo guard panic evidence | lock <your-ip> [ssh-port] | undo`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["evidence"] => {
            let dir = evidence(Path::new(EVIDENCE_DIR), SystemTime::now())?;
            println!(
                "Evidence saved in {}\nCopy it to another computer. A hacked server should be rebuilt, not cleaned.",
                dir.display()
            );
            Ok(0)
        }
        ["lock", ip, rest @ ..] if rest.len() <= 1 => {
            let ip: IpAddr = ip
                .parse()
                .map_err(|_| anyhow::anyhow!("that is not an IP address"))?;
            let port: u16 = rest
                .first()
                .map_or(Ok(22), |p| p.parse())
                .map_err(|_| anyhow::anyhow!("that is not a port number"))?;
            match lock(ip, port) {
                Ok(()) => {
                    let _ = write_private(
                        Path::new(GEN_FILE),
                        &format!(
                            "{}\n",
                            SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map_or(0, |d| d.as_nanos())
                        ),
                    );
                    println!(
                        "Locked. Only {ip} can reach port {port}. Everything else is dropped.\nOpen it again with: sudo guard panic undo (a reboot also clears it)."
                    );
                    Ok(0)
                }
                Err(e) => {
                    println!("{e}");
                    Ok(1)
                }
            }
        }
        ["status"] => {
            println!(
                "{}",
                if nft(None, &["list", "table", "inet", TABLE]).is_ok() {
                    "locked"
                } else {
                    "open"
                }
            );
            Ok(0)
        }
        ["undo-in", secs] => {
            // Started by the web page after a lock: unlocks by itself unless a newer lock was made meanwhile.
            let secs: u64 = secs
                .parse()
                .map_err(|_| anyhow::anyhow!("not a number of seconds"))?;
            anyhow::ensure!(
                (60..=86_400).contains(&secs),
                "between 60 and 86400 seconds"
            );
            let stamp = std::fs::read_to_string(GEN_FILE).unwrap_or_default();
            std::thread::sleep(Duration::from_secs(secs));
            if std::fs::read_to_string(GEN_FILE).unwrap_or_default() == stamp {
                let _ = undo();
            }
            Ok(0)
        }
        ["undo"] => match undo() {
            Ok(()) => {
                println!("Unlocked. The firewall is as it was before.");
                Ok(0)
            }
            Err(e) => {
                println!("{e}");
                Ok(1)
            }
        },
        _ => anyhow::bail!("usage: guard panic evidence | lock <your-ip> [ssh-port] | undo"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_rules_allow_only_the_owner_and_end_with_a_drop() {
        let t = lock_rules("203.0.113.7".parse().unwrap(), 2222);
        assert!(t.contains("ip saddr 203.0.113.7 tcp dport 2222 accept"));
        assert!(t.contains("ct state established,related accept") && t.contains("iif lo accept"));
        let last = t.lines().last().unwrap();
        assert!(last.ends_with("input drop"));
        assert!(
            t.contains("policy accept"),
            "the table must not change the default of other tables"
        );
        let v6 = lock_rules("2001:db8::1".parse().unwrap(), 22);
        assert!(v6.contains("ip6 saddr 2001:db8::1 tcp dport 22 accept"));
    }

    #[test]
    fn wildcard_addresses_and_port_zero_are_refused() {
        assert!(lock("0.0.0.0".parse().unwrap(), 22).is_err());
        assert!(lock("::".parse().unwrap(), 22).is_err());
        assert!(lock("203.0.113.7".parse().unwrap(), 0).is_err());
    }

    #[test]
    fn evidence_is_private_and_holds_the_listed_files() {
        let base = std::env::temp_dir().join(format!("guard-evidence-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir = evidence(&base, SystemTime::now()).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        for (name, _, _) in COMMANDS {
            let p = dir.join(name);
            assert!(p.is_file(), "{name}");
            assert_eq!(std::fs::metadata(&p).unwrap().mode() & 0o777, 0o600);
        }
        assert!(
            std::fs::read_to_string(dir.join("accounts-keys-config.txt"))
                .unwrap()
                .contains("/etc/passwd")
        );
        assert!(
            std::fs::read_to_string(dir.join("README.txt"))
                .unwrap()
                .contains("rebuild")
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

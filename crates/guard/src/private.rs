//! Hide SSH behind a private network (WireGuard or Tailscale), in two steps.
//!
//! Step 1 puts the private network next to the normal, public SSH. Nothing is closed. Step 2 closes
//! public SSH so only the private network reaches it, and only when the login that asks for it
//! came through the private network, which the engine checks itself. Step 2 arms the 5 minute
//! lockout timer: unless `sudo guard confirm` is run from a NEW login through the private network,
//! the old settings come back. Both steps have a backup and an undo.
//!
//! This module only builds the profile (a small TOML file) and hands it to the engine, which
//! owns every lockout protection. Keys and tokens never go through a command line: WireGuard
//! takes public keys only, and Tailscale reads its auth key from a root-only file.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::bail;
use serde::{Deserialize, Serialize};

use crate::apply_cmd;

const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
/// The firewall file the engine writes. Its SSH line names the interface SSH is limited to.
const RULESET: &str = "/etc/vps-ready/firewall.nft";
/// Where the Tailscale step reads its auth key. The user puts it there in a terminal.
pub const TAILSCALE_KEY_FILE: &str = "/etc/guard/tailscale.key";
/// The window to confirm in, in the same words the other fixes use.
pub const WINDOW: &str = "5m";

/// What the page needs to know.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// `wg0` exists.
    pub wireguard_up: bool,
    /// This server's tunnel address, such as `10.77.0.1/24`.
    pub wireguard_address: String,
    /// How many devices wg0 knows.
    pub wireguard_peers: usize,
    /// `tailscale0` exists.
    pub tailscale_up: bool,
    /// The interface SSH is limited to, if it is.
    pub ssh_only_via: String,
    /// The Tailscale key file is in place (root only, mode 600).
    pub tailscale_key_ready: bool,
    /// Ports other computers can reach right now, as `443/tcp`. Excludes SSH and loopback.
    pub open_ports: Vec<String>,
}

/// A device that may reach this server over the private network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Name, such as `laptop`.
    pub name: String,
    /// Its WireGuard public key.
    pub key: String,
    /// The last part of its tunnel address, 2 to 254.
    pub host: u8,
}

/// A name for a device: lowercase letters, digits and `-`, up to 20.
#[must_use]
pub fn valid_name(s: &str) -> bool {
    (1..=20).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A WireGuard public key: 43 base64 characters and `=`.
#[must_use]
pub fn valid_key(s: &str) -> bool {
    s.len() == 44
        && s.ends_with('=')
        && s[..43]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        && matches!(
            s.as_bytes()[42],
            b'A' | b'E'
                | b'I'
                | b'M'
                | b'Q'
                | b'U'
                | b'Y'
                | b'c'
                | b'g'
                | b'k'
                | b'o'
                | b's'
                | b'w'
                | b'0'
                | b'4'
                | b'8'
        )
}

/// A port to keep open: `443/tcp` or `51821/udp`.
#[must_use]
pub fn valid_allow(s: &str) -> bool {
    s.split_once('/').is_some_and(|(p, proto)| {
        matches!(proto, "tcp" | "udp") && p.parse::<u16>().is_ok_and(|n| n > 0) && p.len() <= 5
    })
}

/// The profile of step 1 for WireGuard.
#[must_use]
pub fn profile_wireguard(p: &Peer) -> String {
    format!(
        "schema = 1\n[modules.\"net.wireguard\"]\npeers = [{{ name = \"{}\", public_key = \"{}\", host = {} }}]\n",
        p.name, p.key, p.host
    )
}

/// The profile of step 1 for Tailscale. The key stays in a file.
#[must_use]
pub fn profile_tailscale() -> String {
    format!("schema = 1\n[modules.\"net.tailscale\"]\nauth_key_file = \"{TAILSCALE_KEY_FILE}\"\n")
}

/// The profile of step 2: SSH only through `iface`, with these ports kept open.
#[must_use]
pub fn profile_via(iface: &str, allow: &[String]) -> String {
    let list = allow
        .iter()
        .map(|a| format!("\"{a}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!("schema = 1\n[modules.\"firewall.inbound\"]\nssh_via = \"{iface}\"\nallow = [{list}]\n")
}

/// The interface the firewall limits SSH to, read from the engine's ruleset text.
#[must_use]
pub fn via_of(ruleset: &str) -> Option<String> {
    ruleset.lines().find_map(|l| {
        let rest = l.trim().strip_prefix("iifname \"")?;
        let (name, tail) = rest.split_once('"')?;
        tail.trim_start()
            .starts_with("tcp dport")
            .then(|| name.to_owned())
    })
}

/// What `ss -H -ltnup` says, as the ports other computers can reach. SSH, loopback and DHCP are left out.
#[must_use]
pub fn open_ports(ss: &str) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for l in ss.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 5 {
            continue;
        }
        let proto = if f[0].starts_with("udp") {
            "udp"
        } else {
            "tcp"
        };
        let local = f[4];
        let Some((addr, port)) = local.rsplit_once(':') else {
            continue;
        };
        let addr = addr.trim_matches(|c| c == '[' || c == ']');
        let public = matches!(addr, "*" | "0.0.0.0" | "::");
        if !public || l.contains("\"sshd\"") || port == "68" || port.parse::<u16>().is_err() {
            continue;
        }
        let item = format!("{port}/{proto}");
        if !v.contains(&item) {
            v.push(item);
        }
    }
    v.sort_by_key(|s| {
        s.split('/')
            .next()
            .and_then(|p| p.parse::<u32>().ok())
            .unwrap_or(0)
    });
    v
}

fn run(prog: &str, args: &[&str]) -> Option<String> {
    let dir = ["/usr/sbin", "/usr/bin", "/sbin", "/bin"]
        .iter()
        .map(|d| Path::new(d).join(prog))
        .find(|p| p.exists())?;
    let out = Command::new(dir)
        .args(args)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Reads this server's state.
#[must_use]
pub fn status() -> Status {
    let wireguard_up = Path::new("/sys/class/net/wg0").exists();
    let addr = |iface: &str| -> String {
        run("ip", &["-4", "-o", "addr", "show", "dev", iface])
            .and_then(|t| {
                t.split_whitespace()
                    .skip_while(|w| *w != "inet")
                    .nth(1)
                    .map(str::to_owned)
            })
            .unwrap_or_default()
    };
    let key_ready = {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(TAILSCALE_KEY_FILE)
            .is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o077 == 0)
    };
    Status {
        wireguard_up,
        wireguard_address: if wireguard_up {
            addr("wg0")
        } else {
            String::new()
        },
        wireguard_peers: if wireguard_up {
            run("wg", &["show", "wg0", "peers"])
                .map_or(0, |t| t.lines().filter(|l| !l.trim().is_empty()).count())
        } else {
            0
        },
        tailscale_up: Path::new("/sys/class/net/tailscale0").exists(),
        ssh_only_via: std::fs::read_to_string(RULESET)
            .ok()
            .and_then(|t| via_of(&t))
            .unwrap_or_default(),
        tailscale_key_ready: key_ready,
        open_ports: open_ports(&run("ss", &["-H", "-ltnup"]).unwrap_or_default()),
    }
}

/// A profile and the words that go with it.
struct Job {
    toml: String,
    /// What the page says first, before the engine's own plan.
    intro: String,
}

fn parse_job(a: &[&str]) -> anyhow::Result<Job> {
    let mut args: Vec<&str> = Vec::new();
    let mut allow: Vec<String> = Vec::new();
    let mut it = a.iter();
    while let Some(x) = it.next() {
        if *x == "--allow" {
            let v = it.next().copied().unwrap_or("");
            if !valid_allow(v) {
                bail!("`{v}` is not a port such as 443/tcp");
            }
            allow.push(v.to_owned());
        } else {
            args.push(x);
        }
    }
    match args.as_slice() {
        ["wg", name, key, host] => {
            let host: u8 = host
                .parse()
                .ok()
                .filter(|h| (2..=254).contains(h))
                .ok_or_else(|| anyhow::anyhow!("the device number must be from 2 to 254"))?;
            if !valid_name(name) {
                bail!("the device name must be lowercase letters, digits and -, up to 20");
            }
            if !valid_key(key) {
                bail!(
                    "that is not a WireGuard public key (44 characters ending in =). Use the public key, never the private one."
                );
            }
            Ok(Job {
                toml: profile_wireguard(&Peer { name: (*name).into(), key: (*key).into(), host }),
                intro: "Step 1 of 2: set up a private WireGuard network next to your normal SSH. Nothing is closed in this step: you can still log in the usual way.".into(),
            })
        }
        ["ts"] => {
            if !status().tailscale_key_ready {
                bail!(
                    "Put a Tailscale auth key in {TAILSCALE_KEY_FILE} first (owned by root, mode 600). Guard never asks you to type it here."
                );
            }
            Ok(Job {
                toml: profile_tailscale(),
                intro: "Step 1 of 2: join this server to your Tailscale network next to your normal SSH. Nothing is closed in this step.".into(),
            })
        }
        ["via", iface] if matches!(*iface, "wg0" | "tailscale0") => Ok(Job {
            toml: profile_via(iface, &allow),
            intro: format!(
                "Step 2 of 2: close public SSH so only {iface} can reach it. This works only if you are logged in through {iface} right now. If it works, you must run `sudo guard confirm` from a NEW login through {iface} within {WINDOW}, or everything is put back by itself."
            ),
        }),
        _ => bail!(
            "usage: guard private status | plan|apply wg <name> <public-key> <2-254> | plan|apply ts | plan|apply via <wg0|tailscale0> [--allow 443/tcp ...] | config <name>"
        ),
    }
}

fn write_profile(toml: &str) -> anyhow::Result<PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = std::env::temp_dir().join("guard-private");
    let _ = std::fs::DirBuilder::new().mode(0o700).create(&dir);
    let path = dir.join("profile.toml");
    let _ = std::fs::remove_file(&path);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    f.write_all(toml.as_bytes())?;
    Ok(path)
}

/// The engine's plan for the profile at `p`, with its closing line made right: the profile is a
/// temporary file, so the command it suggests would not work.
fn plan_text(p: &str, words: &str) -> anyhow::Result<u8> {
    let out = Command::new(std::env::current_exe()?)
        .args(["private", "engine-plan", p])
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()?;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if line.contains("--profile") && line.starts_with("Run `") {
            println!(
                "To make these changes press Apply on the Private SSH page, or run: sudo guard private apply {words}"
            );
        } else {
            println!("{line}");
        }
    }
    Ok(out
        .status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(2))
}

/// `guard private ...`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["status"] => {
            println!("{}", serde_json::to_string(&status())?);
            Ok(0)
        }
        ["engine-plan", p] if p.ends_with("/guard-private/profile.toml") => {
            apply_cmd::run_vps(&["plan", "--profile", p]).map(apply_cmd::exit_u8)
        }
        ["config", name] if valid_name(name) => {
            if !crate::root::running_as_root() {
                bail!("this needs sudo");
            }
            apply_cmd::run_vps(&["wireguard-config", name]).map(apply_cmd::exit_u8)
        }
        [mode @ ("plan" | "apply"), rest @ ..] => {
            if !crate::root::running_as_root() {
                bail!("this needs sudo");
            }
            let job = parse_job(rest)?;
            if *mode == "apply"
                && let Some(m) = crate::offline::refusal("install or change a private network")
            {
                println!("{m}");
                return Ok(1);
            }
            let path = write_profile(&job.toml)?;
            let p = path.display().to_string();
            println!("{}\n", job.intro);
            let code = if *mode == "plan" {
                plan_text(&p, &rest.join(" "))
            } else {
                apply_cmd::apply(Some(&p), &[], WINDOW, true, false, false, true)
            };
            let _ = std::fs::remove_file(&path);
            code
        }
        _ => {
            println!(
                "usage: guard private status | plan|apply wg <name> <public-key> <2-254> | plan|apply ts | plan|apply via <wg0|tailscale0> [--allow 443/tcp ...] | config <name>"
            );
            Ok(2)
        }
    }
}

/// True when `a` is a well-formed step: the web page's helper accepts nothing else.
#[must_use]
pub fn check_args(a: &[&str]) -> bool {
    if a == ["ts"] {
        return true;
    }
    parse_job(a).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

    #[test]
    fn names_keys_and_ports_are_checked_before_they_reach_a_profile() {
        assert!(valid_name("laptop") && valid_name("my-phone2"));
        for bad in [
            "",
            "Laptop",
            "a b",
            "a\"b",
            "-a",
            "1a",
            "a;b",
            &"x".repeat(21),
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
        assert!(valid_key(KEY));
        for bad in [
            "",
            "short=",
            &KEY[..43],
            &format!("{KEY}x"),
            "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8D\"=",
            "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dh=",
        ] {
            assert!(!valid_key(bad), "{bad}");
        }
        assert!(valid_allow("443/tcp") && valid_allow("51821/udp"));
        for bad in [
            "443",
            "0/tcp",
            "443/icmp",
            "443/tcp\"]",
            "99999999/tcp",
            "a/tcp",
        ] {
            assert!(!valid_allow(bad), "{bad}");
        }
    }

    #[test]
    fn profiles_have_only_what_each_step_needs() {
        let w = profile_wireguard(&Peer {
            name: "laptop".into(),
            key: KEY.into(),
            host: 2,
        });
        assert!(
            w.contains("net.wireguard")
                && w.contains("host = 2")
                && !w.contains("firewall")
                && !w.contains("ssh_via"),
            "{w}"
        );
        let t = profile_tailscale();
        assert!(
            t.contains("auth_key_file = \"/etc/guard/tailscale.key\"") && !t.contains("tskey"),
            "{t}"
        );
        let v = profile_via("wg0", &["80/tcp".into(), "443/tcp".into()]);
        assert!(
            v.contains("ssh_via = \"wg0\"") && v.contains("allow = [\"80/tcp\", \"443/tcp\"]"),
            "{v}"
        );
        assert!(profile_via("wg0", &[]).contains("allow = []"));
        for p in [&w, &t, &v] {
            assert!(
                p.starts_with("schema = 1\n") && p.matches('"').count() % 2 == 0,
                "{p}"
            );
        }
    }

    #[test]
    fn the_job_refuses_other_interfaces_private_keys_and_bad_ports() {
        assert!(parse_job(&["via", "eth0"]).is_err());
        assert!(parse_job(&["via", "wg0;reboot"]).is_err());
        assert!(parse_job(&["via", "wg0", "--allow", "80"]).is_err());
        assert!(parse_job(&["wg", "laptop", KEY, "1"]).is_err());
        assert!(parse_job(&["wg", "laptop", KEY, "255"]).is_err());
        assert!(parse_job(&["wg", "laptop", "not a key", "2"]).is_err());
        let ok = parse_job(&["via", "tailscale0", "--allow", "443/tcp"]).unwrap();
        assert!(ok.toml.contains("tailscale0") && ok.intro.contains("sudo guard confirm"));
        let wg = parse_job(&["wg", "laptop", KEY, "2"]).unwrap();
        assert!(wg.intro.contains("Nothing is closed"));
    }

    #[test]
    fn it_reads_the_interface_ssh_is_limited_to() {
        let open = "table inet vps_ready {\n  chain input {\n    tcp dport { 22 } accept\n  }\n}\n";
        assert_eq!(via_of(open), None);
        let closed = "  chain input {\n    iifname \"wg0\" tcp dport { 22 } accept\n    tcp dport { 443 } accept\n";
        assert_eq!(via_of(closed).as_deref(), Some("wg0"));
        let docker = "    iifname \"docker0\" accept\n";
        assert_eq!(via_of(docker), None);
    }

    #[test]
    fn open_ports_leave_out_ssh_loopback_and_dhcp() {
        let ss = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n\
tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=2,fd=5))\n\
tcp LISTEN 0 511 [::]:443 [::]:* users:((\"nginx\",pid=2,fd=6))\n\
tcp LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:*\n\
udp UNCONN 0 0 0.0.0.0:68 0.0.0.0:*\n\
udp UNCONN 0 0 *:51820 *:*\n\
tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n";
        assert_eq!(open_ports(ss), ["80/tcp", "443/tcp", "51820/udp"]);
    }
}

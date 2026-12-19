//! `guard trapblock`: opt-in. An address that really used the fake AI service, or presented a key that exists
//! only in a decoy file here, cannot open new connections to this server for 24 hours.
//!
//! Off by default. Mere scanners are not blocked, only addresses that tried to use the trap or stole a decoy.
//! Never blocked: this computer, private networks, and any address with an open SSH session. Connections that
//! are already open are left alone, and every block ends by itself. A reboot clears the table; Guard puts it
//! back on its next hit while this is switched on. Guard does nothing to the attacker beyond refusing it.

use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::panic::nft;

const TABLE: &str = "guard_trapblock";
/// Marker that the owner switched this on.
pub const MARKER: &str = "/var/lib/guard/trapblock.on";
const HOURS: u32 = 24;

/// The nft script that creates the empty table.
#[must_use]
pub fn rules() -> String {
    format!(
        "add table inet {TABLE}\n\
         add set inet {TABLE} bad4 {{ type ipv4_addr; flags timeout; size 1024; }}\n\
         add set inet {TABLE} bad6 {{ type ipv6_addr; flags timeout; size 1024; }}\n\
         add chain inet {TABLE} input {{ type filter hook input priority -10; policy accept; }}\n\
         add rule inet {TABLE} input ip saddr @bad4 ct state new counter drop\n\
         add rule inet {TABLE} input ip6 saddr @bad6 ct state new counter drop\n"
    )
}

/// Whether Guard may ever block this address: public addresses only.
#[must_use]
pub fn blockable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !(v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_multicast()
                || v.octets()[0] == 100 && (64..128).contains(&v.octets()[1]))
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || s[0] & 0xfe00 == 0xfc00
                || s[0] & 0xffc0 == 0xfe80
                || v.to_ipv4_mapped().is_some())
        }
    }
}

/// The SSH ports from `sshd_config` text (22 when none is set).
#[must_use]
pub fn ssh_ports(config: &str) -> Vec<u16> {
    let mut p: Vec<u16> = config
        .lines()
        .filter_map(|l| {
            l.trim()
                .strip_prefix("Port ")
                .and_then(|v| v.trim().parse().ok())
        })
        .collect();
    if p.is_empty() {
        p.push(22);
    }
    p
}

/// Peer addresses in `ss -Htn state established` output whose local port is one of `ports`.
#[must_use]
pub fn ssh_peers(ss: &str, ports: &[u16]) -> Vec<IpAddr> {
    let strip = |a: &str| {
        a.trim_start_matches('[')
            .rsplit_once(':')
            .map(|(h, p)| (h.trim_end_matches(']').to_owned(), p.to_owned()))
    };
    ss.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (local, peer) = (f.get(2)?, f.get(3)?);
            let (_, lp) = strip(local)?;
            let (ph, _) = strip(peer)?;
            ports
                .contains(&lp.parse().ok()?)
                .then(|| ph.split('%').next().unwrap_or("").parse().ok())
                .flatten()
        })
        .collect()
}

fn tool(name: &str) -> Option<&'static str> {
    ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
        .iter()
        .map(|d| format!("{d}/{name}"))
        .find(|p| Path::new(p).exists())
        .map(|p| &*Box::leak(p.into_boxed_str()))
}

fn out(name: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(tool(name)?)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    o.status
        .success()
        .then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// Whether the table exists now.
#[must_use]
pub fn table_exists() -> bool {
    nft(None, &["list", "table", "inet", TABLE]).is_ok()
}

fn enabled() -> bool {
    Path::new(MARKER).exists()
}

fn ensure() -> Result<(), String> {
    if table_exists() {
        Ok(())
    } else {
        nft(Some(&rules()), &["-f", "-"])
    }
}

/// Switch on.
pub fn on() -> Result<(), String> {
    ensure()?;
    std::fs::create_dir_all("/var/lib/guard")
        .and_then(|()| std::fs::write(MARKER, "on\n"))
        .map_err(|e| e.to_string())
}

/// Switch off and let everyone back in.
pub fn off() -> Result<(), String> {
    let _ = std::fs::remove_file(MARKER);
    if table_exists() {
        nft(None, &["delete", "table", "inet", TABLE])
    } else {
        Ok(())
    }
}

/// Called when someone used the trap. Does nothing unless switched on. Returns whether the address was blocked.
pub fn block(ip: IpAddr) -> bool {
    if !enabled() || !blockable(ip) {
        return false;
    }
    let ports = ssh_ports(&std::fs::read_to_string("/etc/ssh/sshd_config").unwrap_or_default());
    if out("ss", &["-Htn", "state", "established"])
        .is_some_and(|s| ssh_peers(&s, &ports).contains(&ip))
    {
        return false;
    }
    if ensure().is_err() {
        return false;
    }
    let set = if ip.is_ipv4() { "bad4" } else { "bad6" };
    nft(
        Some(&format!(
            "add element inet {TABLE} {set} {{ {ip} timeout {HOURS}h }}\n"
        )),
        &["-f", "-"],
    )
    .is_ok()
}

/// How many addresses are blocked now.
#[must_use]
pub fn blocked() -> Vec<String> {
    let mut v = Vec::new();
    for set in ["bad4", "bad6"] {
        if let Some(t) = out("nft", &["list", "set", "inet", TABLE, set]) {
            for tok in t
                .split(|c: char| c.is_whitespace() || c == ',' || c == '{' || c == '}')
                .filter_map(|t| t.parse::<IpAddr>().ok())
            {
                v.push(tok.to_string());
            }
        }
    }
    v
}

/// `sudo guard trapblock status | on | off | list`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let r: Result<String, String> = match a.as_slice() {
        ["status"] => Ok(format!("{}\nblocked {}", if enabled() { "on" } else { "off" }, blocked().len())),
        ["on"] => on().map(|()| format!("Trap block is on. An address that uses the fake AI service or presents a decoy key cannot open new connections for {HOURS} hours. Never blocked: private addresses and anyone with an open SSH session. Turn off with: sudo guard trapblock off")),
        ["off"] => off().map(|()| "Trap block is off and every blocked address is let back in.".into()),
        ["list"] => Ok(blocked().join("\n")),
        ["block", ip] => match ip.parse::<IpAddr>() {
            Err(_) => Err("That is not an address.".into()),
            Ok(a) if !blockable(a) => Err("Guard never blocks private, local or multicast addresses.".into()),
            Ok(_) if !enabled() => Err("Trap block is off. Turn it on first: sudo guard trapblock on".into()),
            Ok(a) => if block(a) { Ok(format!("{a} cannot open new connections for {HOURS} hours.")) } else { Err("Not blocked: that address has an open SSH session, or the firewall refused.".into()) },
        },
        _ => anyhow::bail!("usage: guard trapblock status | on | off | list | block <address>"),
    };
    match r {
        Ok(t) => {
            println!("{t}");
            Ok(0)
        }
        Err(e) => {
            println!("{e}");
            Ok(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses_can_be_blocked() {
        for ok in ["203.0.113.9", "8.8.8.8", "2001:db8::1"] {
            assert!(blockable(ok.parse().unwrap()), "{ok}");
        }
        for no in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.5",
            "172.16.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00::5",
            "::ffff:10.0.0.1",
            "224.0.0.1",
        ] {
            assert!(!blockable(no.parse().unwrap()), "{no}");
        }
    }

    #[test]
    fn ssh_sessions_are_found_on_every_configured_port() {
        assert_eq!(ssh_ports("# x\nPort 2222\nPort 22\n"), vec![2222, 22]);
        assert_eq!(ssh_ports("PermitRootLogin no\n"), vec![22]);
        let ss = "0 0 10.0.0.2:22 198.51.100.7:50122\n0 0 10.0.0.2:443 203.0.113.9:4000\n0 0 [2001:db8::2]:22 [2001:db8::9]:555\n";
        let peers = ssh_peers(ss, &[22]);
        assert_eq!(
            peers,
            vec![
                "198.51.100.7".parse::<IpAddr>().unwrap(),
                "2001:db8::9".parse().unwrap()
            ]
        );
    }

    #[test]
    fn the_rules_drop_only_new_connections_from_the_sets() {
        let r = rules();
        assert!(
            r.contains("ip saddr @bad4 ct state new")
                && r.contains("flags timeout")
                && !r.contains("established")
        );
    }
}

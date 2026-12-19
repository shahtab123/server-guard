//! `guard outbound`: stop a hacked program from phoning home on strange ports.
//!
//! A reverse shell, a miner or an AI tool that was tricked into sending your files out has to make a new
//! outgoing connection. This adds one firewall table that lets new outgoing connections use only ordinary
//! ports (names, time, web, SSH for git) and rejects the rest. Answers to incoming connections always work,
//! so your own SSH login and your website are unaffected. A reboot clears it; `off` removes it.

use crate::panic::nft;

const TABLE: &str = "guard_outbound";
/// Ports every server needs for new outgoing connections.
const BASE_TCP: &[u16] = &[22, 53, 80, 443, 853];
const BASE_UDP: &[u16] = &[53, 123, 443, 853];

fn list(ports: &[u16]) -> String {
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The nft script. `extra` are more TCP ports the owner chose to allow (mail, a database service, and so on).
#[must_use]
pub fn rules(extra: &[u16]) -> String {
    let mut tcp: Vec<u16> = BASE_TCP.iter().chain(extra).copied().collect();
    tcp.sort_unstable();
    tcp.dedup();
    format!(
        "add table inet {TABLE}\n\
         add chain inet {TABLE} output {{ type filter hook output priority 0; policy accept; }}\n\
         add rule inet {TABLE} output oif lo accept\n\
         add rule inet {TABLE} output ct state established,related accept\n\
         add rule inet {TABLE} output meta l4proto {{ icmp, ipv6-icmp }} accept\n\
         add rule inet {TABLE} output udp dport {{ 67, 68, 546, 547 }} accept\n\
         add rule inet {TABLE} output tcp dport {{ {} }} accept\n\
         add rule inet {TABLE} output udp dport {{ {} }} accept\n\
         add rule inet {TABLE} output counter reject\n",
        list(&tcp),
        list(BASE_UDP)
    )
}

/// Whether the lock is on.
#[must_use]
pub fn is_on() -> bool {
    nft(None, &["list", "table", "inet", TABLE]).is_ok()
}

/// Turn it on. Refuses to add the table twice.
pub fn on(extra: &[u16]) -> Result<(), String> {
    if extra.iter().any(|p| *p == 0) {
        return Err("A port number cannot be 0.".into());
    }
    if extra.len() > 20 {
        return Err("Allow at most 20 extra ports.".into());
    }
    if is_on() {
        return Err(
            "The outgoing lock is already on. Run guard outbound off first to change it.".into(),
        );
    }
    nft(Some(&rules(extra)), &["-f", "-"])
}

/// Turn it off.
pub fn off() -> Result<(), String> {
    if !is_on() {
        return Err("The outgoing lock is not on.".into());
    }
    nft(None, &["delete", "table", "inet", TABLE])
}

/// `sudo guard outbound status | on [extra-tcp-ports...] | off`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match a.as_slice() {
        ["status"] => {
            println!("{}", if is_on() { "on" } else { "off" });
            return Ok(0);
        }
        ["on", ports @ ..] => {
            let parsed: Result<Vec<u16>, _> = ports.iter().map(|p| p.parse::<u16>()).collect();
            match parsed {
                Ok(extra) => on(&extra).map(|()| {
                    format!(
                        "Outgoing lock is on. New outgoing connections may use only ports {} (TCP) and {} (UDP){}.\nIncoming logins and website visits are not affected. If something stops working, run: sudo guard outbound off\nA reboot also clears it.",
                        list(BASE_TCP),
                        list(BASE_UDP),
                        if extra.is_empty() { String::new() } else { format!(", plus TCP {}", list(&extra)) }
                    )
                }),
                Err(_) => Err("Ports must be numbers, like: guard outbound on 25 587".to_owned()),
            }
        }
        ["off"] => off().map(|()| "Outgoing lock is off.".to_owned()),
        _ => anyhow::bail!("usage: guard outbound status | on [extra tcp ports] | off"),
    };
    match result {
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
    fn rules_allow_replies_and_basics_then_reject() {
        let t = rules(&[]);
        assert!(t.contains("ct state established,related accept") && t.contains("oif lo accept"));
        assert!(t.contains("tcp dport { 22, 53, 80, 443, 853 } accept"));
        assert!(t.contains("policy accept"), "must not change other tables");
        assert!(t.lines().last().unwrap().ends_with("reject"));
        assert!(!t.contains("4444"));
    }

    #[test]
    fn extra_ports_are_added_once_and_sorted() {
        let t = rules(&[587, 25, 443, 587]);
        assert!(t.contains("tcp dport { 22, 25, 53, 80, 443, 587, 853 } accept"));
    }

    #[test]
    fn bad_extra_ports_are_refused() {
        assert!(on(&[0]).is_err());
        assert!(on(&[1; 21]).is_err());
    }
}

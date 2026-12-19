//! `guard outside <host>`: what the internet can reach on a server, seen from outside.
//!
//! Run from the owner's own computer. It makes plain TCP connections to one host and nothing else:
//! no packets that exploit anything, no scan of other hosts, nothing sent to a third party.
//! The answer is what a stranger scanning the server would see, so it also shows whether the firewall works.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;

use crate::exposure::{ADMIN_PORTS, AI_PORTS, DB_PORTS};

/// How long one connection attempt may take.
const TIMEOUT: Duration = Duration::from_millis(1500);
/// Connections tried at the same time.
const WORKERS: usize = 100;

/// Ports that are normal to have open on a web server.
const EXPECTED: &[(u16, &str)] = &[(22, "SSH"), (80, "Web (HTTP)"), (443, "Web (HTTPS)")];

/// Other ports worth naming, with why they are risky when the whole internet can reach them.
const RISKY: &[(u16, &str, &str)] = &[
    (21, "FTP", "sends passwords in the open"),
    (23, "Telnet", "sends passwords in the open"),
    (25, "Mail (SMTP)", "open mail relays are abused for spam"),
    (111, "RPC", "rarely needed from the internet"),
    (135, "Windows RPC", "a common way in"),
    (139, "Windows file sharing", "a common way in"),
    (445, "Windows file sharing", "a common way in"),
    (1080, "SOCKS proxy", "open proxies are abused"),
    (3389, "Remote Desktop", "a common way in"),
    (5900, "VNC remote screen", "a common way in"),
    (5985, "Windows remote management", "a common way in"),
];

/// Extra ports scanned above 1024 (databases and admin panels come from the exposure tables).
const EXTRA: &[u16] = &[
    1194, 1723, 3128, 5000, 5060, 8000, 8008, 8081, 8088, 25565, 27018, 50051,
];

/// One open port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpenPort {
    /// The port number.
    pub port: u16,
    /// What usually listens there.
    pub service: String,
    /// `expected`, `check` or `risky`.
    pub verdict: String,
    /// One plain sentence.
    pub note: String,
}

/// The whole answer.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// What the owner typed.
    pub host: String,
    /// The address that was scanned.
    pub address: String,
    /// How many ports were tried.
    pub scanned: usize,
    /// Open ports, lowest first.
    pub open: Vec<OpenPort>,
    /// How many are `risky`.
    pub risky: usize,
    /// Who acts next.
    pub next_step: String,
}

/// Ports to try: 1 to 1024, the database and admin tables, and a few more.
#[must_use]
pub fn port_list() -> Vec<u16> {
    let mut set: BTreeSet<u16> = (1..=1024).collect();
    set.extend(DB_PORTS.iter().map(|(p, _)| *p));
    set.extend(ADMIN_PORTS.iter().map(|(p, _)| *p));
    set.extend(AI_PORTS.iter().map(|(p, _)| *p));
    set.extend(RISKY.iter().map(|(p, _, _)| *p));
    set.extend(EXTRA.iter().copied());
    set.into_iter().collect()
}

/// What an open port means.
#[must_use]
pub fn classify(port: u16) -> OpenPort {
    let mk = |service: &str, verdict: &str, note: &str| OpenPort {
        port,
        service: service.into(),
        verdict: verdict.into(),
        note: note.into(),
    };
    if let Some((_, name)) = EXPECTED.iter().find(|(p, _)| *p == port) {
        let note = if port == 22 {
            "Expected. Keys only, no passwords, is safest."
        } else {
            "Expected on a web server."
        };
        return mk(name, "expected", note);
    }
    if let Some((_, name)) = DB_PORTS.iter().find(|(p, _)| *p == port) {
        return mk(
            name,
            "risky",
            "A database the whole internet can reach. Bind it to 127.0.0.1 or block it in the firewall.",
        );
    }
    if let Some((_, name)) = AI_PORTS.iter().find(|(p, _)| *p == port) {
        return mk(
            name,
            "risky",
            "An AI tool the whole internet can reach, usually with no login. Bind it to 127.0.0.1 or use a private network.",
        );
    }
    if let Some((_, name)) = ADMIN_PORTS.iter().find(|(p, _)| *p == port) {
        return mk(
            name,
            "risky",
            "An admin or control panel the whole internet can reach. Bind it to 127.0.0.1 or use a private network.",
        );
    }
    if let Some((_, name, why)) = RISKY.iter().find(|(p, _, _)| *p == port) {
        return mk(
            name,
            "risky",
            &format!("{name}: {why}. Close it unless you know you need it."),
        );
    }
    mk(
        "Unknown service",
        "check",
        "Something answers here. If you do not know what it is, close it.",
    )
}

/// Tries each port with a plain TCP connection; returns the ones that accepted.
#[must_use]
pub fn scan(ip: IpAddr, ports: &[u16], timeout: Duration, workers: usize) -> Vec<u16> {
    let next = Arc::new(AtomicUsize::new(0));
    let found = Arc::new(Mutex::new(Vec::new()));
    let ports: Arc<Vec<u16>> = Arc::new(ports.to_vec());
    let mut handles = Vec::new();
    for _ in 0..workers.clamp(1, 256) {
        let (next, found, ports) = (next.clone(), found.clone(), ports.clone());
        handles.push(std::thread::spawn(move || {
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(&port) = ports.get(i) else { break };
                if TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout).is_ok() {
                    if let Ok(mut f) = found.lock() {
                        f.push(port);
                    }
                }
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    let mut v = found.lock().map(|g| g.clone()).unwrap_or_default();
    v.sort_unstable();
    v
}

/// A single host name or address: no ranges, no URLs, no ports, no spaces.
pub fn valid_host(host: &str) -> Result<(), String> {
    let ok_char = |c: char| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':';
    // A single colon would be "name:22", a port, which is refused; two or more is an IPv6 address.
    let one_colon = host.matches(':').count() == 1;
    if host.is_empty() || host.len() > 253 || !host.chars().all(ok_char) || one_colon {
        return Err("Give one server name or address, like example.com or 203.0.113.10 (no ranges, no http://, no port).".into());
    }
    Ok(())
}

/// Scans `host` and builds the report.
pub fn run_scan(host: &str) -> Result<Report, String> {
    valid_host(host)?;
    let addr = (host, 0u16)
        .to_socket_addrs()
        .map_err(|_| format!("Could not find a server called {host}."))?
        .find(|a| a.is_ipv4())
        .or_else(|| {
            (host, 0u16)
                .to_socket_addrs()
                .ok()
                .and_then(|mut i| i.next())
        })
        .ok_or_else(|| format!("Could not find a server called {host}."))?;
    let ports = port_list();
    let open: Vec<OpenPort> = scan(addr.ip(), &ports, TIMEOUT, WORKERS)
        .into_iter()
        .map(classify)
        .collect();
    let risky = open.iter().filter(|o| o.verdict == "risky").count();
    let next = if open.iter().any(|o| o.verdict != "expected") {
        "owner"
    } else {
        "none"
    };
    Ok(Report {
        host: host.into(),
        address: addr.ip().to_string(),
        scanned: ports.len(),
        open,
        risky,
        next_step: next.into(),
    })
}

/// Plain-text report.
#[must_use]
pub fn render(r: &Report) -> String {
    let mut s = format!(
        "Seen from outside: {} ({}). Tried {} ports.\n",
        r.host, r.address, r.scanned
    );
    if r.open.is_empty() {
        s.push_str("No port answered. Nothing is reachable from here.\n");
    }
    for o in &r.open {
        let tag = match o.verdict.as_str() {
            "expected" => "ok   ",
            "risky" => "RISKY",
            _ => "check",
        };
        s.push_str(&format!(
            "  {tag}  {:>5}  {:<26} {}\n",
            o.port, o.service, o.note
        ));
    }
    if r.risky > 0 {
        s.push_str(&format!("\n{} open port(s) are risky. Fix them with `sudo guard ui` (Fixes) or close them in the firewall.\n", r.risky));
    } else if r.open.iter().any(|o| o.verdict == "check") {
        s.push_str("\nSome open ports are not recognised. Close the ones you do not use.\n");
    } else {
        s.push_str("\nOnly the expected ports are open.\n");
    }
    s.push_str(
        "UDP ports are not tried. A closed answer here does not prove the server is safe.\n",
    );
    s
}

/// `guard outside <host>`. Exit 0 when nothing risky answers, 1 when something does, 2 on bad input.
pub fn cli(args: &[String], json: bool) -> anyhow::Result<u8> {
    let host = match args {
        [h] => h.as_str(),
        _ => anyhow::bail!(
            "usage: guard outside <server name or address>  (scans one server only; use it on servers you own)"
        ),
    };
    let r = run_scan(host).map_err(anyhow::Error::msg)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        print!("{}", render(&r));
    }
    Ok(u8::from(r.risky > 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};

    #[test]
    fn port_list_is_sorted_unique_and_covers_the_tables() {
        let p = port_list();
        assert!(p.windows(2).all(|w| w[0] < w[1]));
        for must in [
            22, 80, 443, 3306, 5432, 6379, 27017, 2375, 3389, 11434, 8888, 8188,
        ] {
            assert!(p.contains(&must), "{must}");
        }
        assert!(p.len() < 1200);
    }

    #[test]
    fn classifies_expected_risky_and_unknown_ports() {
        assert_eq!(classify(22).verdict, "expected");
        assert_eq!(classify(443).verdict, "expected");
        let db = classify(6379);
        assert_eq!(
            (db.verdict.as_str(), db.service.as_str()),
            ("risky", "Redis")
        );
        assert_eq!(classify(2375).verdict, "risky");
        assert_eq!(classify(11434).verdict, "risky", "Ollama has no login");
        assert!(classify(11434).service.contains("Ollama"));
        assert_eq!(classify(3389).verdict, "risky");
        assert_eq!(classify(4444).verdict, "check");
    }

    #[test]
    fn scan_finds_exactly_the_open_ports_on_this_machine() {
        let a = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let b = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let (pa, pb) = (
            a.local_addr().unwrap().port(),
            b.local_addr().unwrap().port(),
        );
        let closed = {
            let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let mut want = vec![pa, pb];
        want.sort_unstable();
        let got = scan(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &[pa, pb, closed],
            Duration::from_millis(500),
            8,
        );
        assert_eq!(got, want);
    }

    #[test]
    fn hosts_must_be_one_plain_name() {
        for ok in [
            "example.com",
            "203.0.113.10",
            "my-server.example.org",
            "::1",
        ] {
            assert!(valid_host(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "10.0.0.0/24",
            "http://example.com",
            "example.com:22",
            "a b",
            "a;b",
            "$(id)",
            "1.2.3.4,5.6.7.8",
        ] {
            assert!(valid_host(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn report_text_names_risks_and_says_what_it_did_not_try() {
        let open = vec![classify(22), classify(6379)];
        let r = Report {
            host: "h".into(),
            address: "1.2.3.4".into(),
            scanned: 5,
            risky: 1,
            open,
            next_step: "owner".into(),
        };
        let t = render(&r);
        assert!(
            t.contains("RISKY") && t.contains("Redis") && t.contains("1 open port(s) are risky")
        );
        assert!(t.contains("UDP ports are not tried"));
        let clean = Report {
            host: "h".into(),
            address: "1.2.3.4".into(),
            scanned: 5,
            risky: 0,
            open: vec![classify(22), classify(443)],
            next_step: "none".into(),
        };
        assert!(render(&clean).contains("Only the expected ports are open"));
    }
}

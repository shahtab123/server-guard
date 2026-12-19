//! The slow SSH trap: a fake SSH port that wastes the time of automated scanners.
//!
//! A real SSH client waits for the server's banner before it does anything else. This service never
//! sends one. It accepts the connection, then writes one short, meaningless line every few seconds,
//! so a scanner that waits for a banner stays stuck on it for hours instead of moving on. It never
//! reads, never runs anything and never sends a real SSH version string. Every visit is one line on
//! stdout (`ip`), which the watcher turns into a quiet note: nobody has a reason to touch this port.
//!
//! It runs as the unprivileged `nobody` user like the fake AI service, and is only started by
//! `guard watch` while its marker file exists (`guard decoys ssh-on`).

use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::sanitize;
use crate::webshell::{self, Finding};

/// Present while the slow SSH trap should run.
pub const MARKER: &str = "/var/lib/guard/trap-ssh-on";
/// Whether the trap is running, or why not.
pub const STATE: &str = "/var/lib/guard/trap-ssh-state";
/// The port it listens on. Not 22, so it never touches the real SSH service.
pub const PORT: u16 = 2222;

const MAX_LIVE: usize = 64;
/// Seconds between two lines sent to one visitor.
const DRIP_SECS: u64 = 10;
/// A visitor is let go after this long, so one scanner cannot hold a slot forever.
const MAX_HOLD_SECS: u64 = 3600;
/// One note per address in this many seconds.
const QUIET_SECS: u64 = 3600;

/// One line of nothing. It must never start with `SSH-`, which would end the wait.
#[must_use]
pub fn drip_line(n: u64) -> String {
    let mut x = n.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut s = String::from("x");
    for _ in 0..8 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.push(char::from(b'a' + u8::try_from(x % 26).unwrap_or(0)));
    }
    s.push_str("\r\n");
    s
}

fn hold(mut s: TcpStream) {
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    let Ok(peer) = s.peer_addr() else { return };
    if writeln!(std::io::stdout(), "{}", peer.ip())
        .and_then(|()| std::io::stdout().flush())
        .is_err()
    {
        std::process::exit(1);
    }
    let mut n = 0_u64;
    let mut held = 0;
    while held < MAX_HOLD_SECS {
        if s.write_all(drip_line(n).as_bytes())
            .and_then(|()| s.flush())
            .is_err()
        {
            return;
        }
        n += 1;
        std::thread::sleep(Duration::from_secs(DRIP_SECS));
        held += DRIP_SECS;
    }
}

/// `guard tarpit-serve --port N`: runs unprivileged, holds visitors, prints one line per visit.
pub fn serve(port: u16) -> anyhow::Result<u8> {
    let listener = TcpListener::bind(("0.0.0.0", port))?;
    let live = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(s) = conn else { continue };
        if live.load(Ordering::SeqCst) >= MAX_LIVE {
            continue;
        }
        live.fetch_add(1, Ordering::SeqCst);
        let live2 = Arc::clone(&live);
        std::thread::spawn(move || {
            hold(s);
            live2.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(0)
}

/// Turns one visit line into a note, unless that address was reported recently.
pub fn on_hit(line: &str, seen: &mut BTreeMap<String, u64>, now: u64) -> Option<Finding> {
    let ip: IpAddr = line.trim().parse().ok()?;
    let key = ip.to_string();
    if seen
        .get(&key)
        .is_some_and(|t| now.saturating_sub(*t) < QUIET_SECS)
    {
        return None;
    }
    if seen.len() > 1000 {
        seen.clear();
    }
    seen.insert(key.clone(), now);
    Some(Finding {
        kind: "trap".into(),
        target: sanitize::clean(&format!("{key} ssh-trap")),
        reason: "someone connected to the fake SSH port and is being kept waiting; nobody has a reason to use it".into(),
        urgent: false,
    })
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_private(path: &Path, text: &str) {
    let _ = std::fs::write(path, text);
}

fn spawn_trap(exe: &Path) -> std::io::Result<std::process::Child> {
    use std::process::{Command, Stdio};
    Command::new("setpriv")
        .args([
            "--reuid=65534",
            "--regid=65534",
            "--clear-groups",
            "--no-new-privs",
            "--inh-caps=-all",
            "--bounding-set=-all",
        ])
        .arg(exe)
        .arg("tarpit-serve")
        .arg("--port")
        .arg(PORT.to_string())
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
}

fn read_visits(out: std::process::ChildStdout) {
    use std::io::{BufRead, Read};
    let mut seen = BTreeMap::new();
    for line in std::io::BufReader::new(out.take(1 << 24))
        .lines()
        .map_while(Result::ok)
    {
        if let Some(finding) = on_hit(&line, &mut seen, now_secs()) {
            webshell::record(
                std::slice::from_ref(&finding),
                Path::new(crate::decoys::TRAP_FINDINGS),
            );
        }
    }
}

/// Keeps the slow SSH trap running while its marker exists. Called once by `guard watch`.
pub fn supervise() {
    std::thread::spawn(|| {
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let mut child: Option<std::process::Child> = None;
        loop {
            let want = Path::new(MARKER).exists();
            if let Some(c) = child.as_mut() {
                if c.try_wait().ok().flatten().is_some() || !want {
                    let _ = c.kill();
                    let _ = c.wait();
                    child = None;
                }
            }
            if want && child.is_none() {
                match spawn_trap(&exe) {
                    Ok(mut c) => {
                        if let Some(out) = c.stdout.take() {
                            std::thread::spawn(move || read_visits(out));
                        }
                        std::thread::sleep(Duration::from_secs(1));
                        if c.try_wait().ok().flatten().is_some() {
                            write_private(
                                Path::new(STATE),
                                &format!(
                                    "not running: could not listen on port {PORT} (in use?)\n"
                                ),
                            );
                        } else {
                            write_private(Path::new(STATE), "running\n");
                            child = Some(c);
                        }
                    }
                    Err(e) => write_private(Path::new(STATE), &format!("not running: {e}\n")),
                }
            }
            if !want {
                let _ = std::fs::remove_file(STATE);
            }
            std::thread::sleep(Duration::from_secs(10));
        }
    });
}

/// `guard decoys ssh-on` and `ssh-off`.
pub fn set(on: bool) -> String {
    if on {
        write_private(Path::new(MARKER), "on\n");
        format!(
            "The slow SSH trap is on (port {PORT}, not your real SSH port). The watcher starts it within seconds."
        )
    } else {
        let _ = std::fs::remove_file(MARKER);
        "The slow SSH trap is off.".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_drip_never_looks_like_an_ssh_banner() {
        for n in 0..200 {
            let l = drip_line(n);
            assert!(!l.starts_with("SSH-"), "{l}");
            assert!(l.ends_with("\r\n") && l.len() < 20);
        }
    }

    #[test]
    fn one_note_per_address_per_hour_and_junk_is_ignored() {
        let mut seen = BTreeMap::new();
        let first = on_hit("203.0.113.9", &mut seen, 1000).expect("first visit is noted");
        assert!(!first.urgent);
        assert!(on_hit("203.0.113.9", &mut seen, 1100).is_none());
        assert!(on_hit("203.0.113.9", &mut seen, 1000 + QUIET_SECS).is_some());
        assert!(on_hit("not an address", &mut seen, 1000).is_none());
    }

    #[test]
    fn a_visitor_is_held_and_gets_no_banner() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            if let Ok((s, _)) = listener.accept() {
                let mut s = s;
                let _ = s.write_all(drip_line(0).as_bytes());
                std::thread::sleep(Duration::from_secs(2));
            }
        });
        let mut c = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        let mut buf = [0_u8; 32];
        let n = std::io::Read::read(&mut c, &mut buf).expect("read");
        assert!(n > 0 && !buf[..n].starts_with(b"SSH-"));
    }
}

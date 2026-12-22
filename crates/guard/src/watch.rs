//! `guard watch`: re-checks a few things on a timer and sends an alert for what is new.
//! Alerts: a new SSH login, a new open port, disk almost full, CPU stuck high.
//! The first look only records a baseline, so an old server does not flood the phone.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::alerts::{self, Alert};
use crate::sanitize;
use crate::ui::settings::{self, Settings};

/// Where the watcher remembers what it has seen.
pub const STATE_FILE: &str = "/var/lib/guard/watch-state";
/// Written after every look; the UI reads its age.
pub const HEARTBEAT_FILE: &str = "/var/lib/guard/watch-heartbeat";

const HIGH: u32 = 90;
const BACK_TO_NORMAL: u32 = 80;
const MAX_LOGINS: usize = 30;

/// What the server looks like right now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Listening sockets like `0.0.0.0:22`.
    pub ports: BTreeSet<String>,
    /// Recent login lines.
    pub logins: BTreeSet<String>,
    /// Percent of `/` used.
    pub disk_pct: Option<u32>,
    /// Load against cores, percent.
    pub cpu_pct: Option<u32>,
}

/// What the watcher remembers between looks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    ports: BTreeSet<String>,
    logins: BTreeSet<String>,
    disk_high: bool,
    cpu_high: bool,
}

fn level(now: Option<u32>, was_high: bool) -> bool {
    match now {
        Some(p) if p >= HIGH => true,
        Some(p) if p < BACK_TO_NORMAL => false,
        _ => was_high,
    }
}

/// Compares a look with the last one. `prev` is `None` on the very first look (baseline only).
/// Returns the alerts the owner asked for and the state to remember.
#[must_use]
pub fn diff(prev: Option<&State>, snap: &Snapshot, events: &[String]) -> (Vec<Alert>, State) {
    let want = |e: &str| events.iter().any(|x| x == e);
    let next = State {
        ports: snap.ports.clone(),
        logins: snap.logins.clone(),
        disk_high: level(snap.disk_pct, prev.is_some_and(|p| p.disk_high)),
        cpu_high: level(snap.cpu_pct, prev.is_some_and(|p| p.cpu_high)),
    };
    let Some(prev) = prev else {
        return (Vec::new(), next);
    };
    let mut out = Vec::new();
    if want("login") {
        for l in snap.logins.difference(&prev.logins) {
            out.push(Alert {
                title: "New SSH login".into(),
                body: l.clone(),
            });
        }
    }
    if want("port") {
        for p in snap.ports.difference(&prev.ports) {
            out.push(Alert {
                title: "New open port".into(),
                body: format!("Something started listening on {p}"),
            });
        }
    }
    if want("disk") && next.disk_high && !prev.disk_high {
        out.push(Alert {
            title: "Disk almost full".into(),
            body: format!("The main disk is {}% full.", snap.disk_pct.unwrap_or(0)),
        });
    }
    if want("cpu") && next.cpu_high && !prev.cpu_high {
        out.push(Alert {
            title: "CPU stuck high".into(),
            body: format!(
                "The server has been busy: load is {}% of its capacity.",
                snap.cpu_pct.unwrap_or(0)
            ),
        });
    }
    (out, next)
}

impl State {
    /// File text.
    #[must_use]
    pub fn render(&self) -> String {
        let mut s = format!(
            "disk_high={}\ncpu_high={}\n",
            u8::from(self.disk_high),
            u8::from(self.cpu_high)
        );
        for p in &self.ports {
            s.push_str(&format!("port={p}\n"));
        }
        for l in &self.logins {
            s.push_str(&format!("login={l}\n"));
        }
        s
    }

    /// Reads file text.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let mut st = Self::default();
        for line in text.lines() {
            match line.split_once('=') {
                Some(("disk_high", v)) => st.disk_high = v == "1",
                Some(("cpu_high", v)) => st.cpu_high = v == "1",
                Some(("port", v)) => {
                    st.ports.insert(v.to_owned());
                }
                Some(("login", v)) => {
                    st.logins.insert(v.to_owned());
                }
                _ => {}
            }
        }
        st
    }
}

/// `ss -H -tuln` output to `address:port` strings.
#[must_use]
pub fn parse_ports(ss: &str) -> BTreeSet<String> {
    ss.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let proto = f.next()?;
            let local = f.nth(3)?;
            Some(format!("{proto} {local}"))
        })
        .collect()
}

/// `last -F -w` output to login lines (no reboots, no summary line).
#[must_use]
pub fn parse_logins(last: &str) -> BTreeSet<String> {
    last.lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with("wtmp begins")
                && !l.starts_with("reboot")
                && !l.starts_with("shutdown")
        })
        .take(MAX_LOGINS)
        .map(|l| {
            sanitize::clean(l)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

fn run(prog: &str, args: &[&str]) -> Option<String> {
    let path = ["/usr/bin", "/usr/sbin", "/bin", "/sbin"]
        .iter()
        .map(|d| Path::new(d).join(prog))
        .find(|p| p.exists())?;
    let out = Command::new(path)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Looks at the server now. Anything that cannot be read is left empty, never guessed.
#[must_use]
pub fn look() -> Snapshot {
    let sys = crate::ui::sysinfo::read();
    Snapshot {
        ports: run("ss", &["-H", "-tuln"])
            .map(|t| parse_ports(&t))
            .unwrap_or_default(),
        logins: run("last", &["-F", "-w", "-n", "30"])
            .map(|t| parse_logins(&t))
            .unwrap_or_default(),
        disk_pct: sys.disk_pct,
        cpu_pct: sys.cpu_pct,
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    std::io::Write::write_all(&mut f, text.as_bytes())?;
    std::fs::rename(tmp, path)
}

/// One look, one round of alerts. Returns how many alerts were delivered and how many failed.
pub fn once() -> (usize, Vec<String>) {
    let cfg = Settings::parse(&std::fs::read_to_string(settings::FILE).unwrap_or_default());
    let host = crate::ui::sysinfo::read().host;
    let prev = std::fs::read_to_string(STATE_FILE)
        .ok()
        .map(|t| State::parse(&t));
    let (alerts, next) = diff(prev.as_ref(), &look(), &cfg.events);
    let mut sent = 0;
    let mut failed = Vec::new();
    if cfg.channel != "none" {
        for a in &alerts {
            match alerts::send(&cfg, &host, a) {
                Ok(()) => sent += 1,
                Err(e) => failed.push(e),
            }
        }
    }
    // Remember the new state only for alerts that went out or were not wanted, so a failed send is tried again.
    let remember = if failed.is_empty() || cfg.channel == "none" {
        next
    } else {
        prev.unwrap_or(next)
    };
    let _ = write_private(Path::new(STATE_FILE), &remember.render());
    let (s2, f2) = webshell_round(&cfg, &host);
    sent += s2;
    failed.extend(f2);
    let on = |e: &str| cfg.channel != "none" && cfg.events.iter().any(|x| x == e);
    for a in crate::regress::due(now_secs(), on("regress"), false) {
        match alerts::send(&cfg, &host, &a) {
            Ok(()) => sent += 1,
            Err(e) => failed.push(e),
        }
    }
    for a in crate::digest::due(on("digestdaily"), on("digest")) {
        match alerts::send(&cfg, &host, &a) {
            Ok(()) => sent += 1,
            Err(e) => failed.push(e),
        }
    }
    if let Some(a) = crate::anomaly::due(on("anomaly")) {
        match alerts::send(&cfg, &host, &a) {
            Ok(()) => sent += 1,
            Err(e) => failed.push(e),
        }
    }
    if let Some(a) = crate::fim::due(on("fim")) {
        match alerts::send(&cfg, &host, &a) {
            Ok(()) => sent += 1,
            Err(e) => failed.push(e),
        }
    }
    if let Some(a) = crate::codewatch::due(on("code")) {
        match alerts::send(&cfg, &host, &a) {
            Ok(()) => sent += 1,
            Err(e) => failed.push(e),
        }
    }
    if let Some(a) = crate::containerwatch::due(on("container")) {
        match alerts::send(&cfg, &host, &a) {
            Ok(()) => sent += 1,
            Err(e) => failed.push(e),
        }
    }
    if let Some(a) = crate::updatecheck::due(on("guardupdate")) {
        match alerts::send(&cfg, &host, &a) {
            Ok(()) => sent += 1,
            Err(e) => failed.push(e),
        }
    }
    let ran = crate::auditlog::round();
    if !ran.is_empty() && cfg.channel != "none" && cfg.events.iter().any(|e| e == "audit") {
        let body: Vec<String> = ran
            .iter()
            .map(|f| format!("{}: {}", f.target, f.reason))
            .collect();
        match alerts::send(
            &cfg,
            &host,
            &Alert {
                title: "Program started from a temporary folder".into(),
                body: body.join(" | "),
            },
        ) {
            Ok(()) => sent += 1,
            Err(e) => failed.push(e),
        }
    }
    let touched = crate::decoys::files_round();
    if !touched.is_empty() && cfg.channel != "none" && cfg.events.iter().any(|e| e == "decoy") {
        let body: Vec<String> = touched
            .iter()
            .take(5)
            .map(|f| format!("{}: {}", f.target, f.reason))
            .collect();
        match alerts::send(
            &cfg,
            &host,
            &Alert {
                title: "Decoy touched".into(),
                body: body.join(" | "),
            },
        ) {
            Ok(()) => sent += 1,
            Err(e) => failed.push(e),
        }
    }
    let _ = write_private(Path::new(HEARTBEAT_FILE), &format!("{}\n", now_secs()));
    (sent, failed)
}

/// Sends one alert for `event` if it is chosen in Settings. Used by background threads.
pub fn send_event_alert(event: &str, title: &str, body: &str) {
    let cfg = Settings::parse(&std::fs::read_to_string(settings::FILE).unwrap_or_default());
    if cfg.channel != "none" && cfg.events.iter().any(|e| e == event) {
        let host = crate::ui::sysinfo::read().host;
        let _ = alerts::send(
            &cfg,
            &host,
            &Alert {
                title: title.into(),
                body: body.into(),
            },
        );
    }
}

/// Processes already reported (pid and start time), so one shell is reported once.
const WEBSHELL_SEEN: &str = "/var/lib/guard/webshell-seen";

/// Web shell watch: always written to the findings list; sent as an alert when that event is chosen.
fn webshell_round(cfg: &Settings, host: &str) -> (usize, Vec<String>) {
    use crate::webshell::{self, Finding};
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let live = webshell::scan_processes(Path::new("/proc"), &passwd);
    let seen: BTreeSet<String> = std::fs::read_to_string(WEBSHELL_SEEN)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect();
    let keys: BTreeSet<String> = live
        .iter()
        .map(|(p, _)| format!("{}:{}", p.pid, p.start))
        .collect();
    let mut found: Vec<Finding> = live
        .iter()
        .filter(|(p, _)| !seen.contains(&format!("{}:{}", p.pid, p.start)))
        .map(|(p, why)| Finding {
            kind: "process".into(),
            target: p.cmd.clone(),
            reason: why.clone(),
            urgent: true,
        })
        .collect();
    let _ = write_private(
        Path::new(WEBSHELL_SEEN),
        &keys.iter().map(|k| format!("{k}\n")).collect::<String>(),
    );
    found.extend(webshell::files_look(
        Path::new(webshell::FILES_STATE),
        &webshell::existing_roots(),
    ));
    webshell::record(&found, Path::new(webshell::FINDINGS));
    if found.is_empty() || cfg.channel == "none" || !cfg.events.iter().any(|e| e == "webshell") {
        return (0, Vec::new());
    }
    let urgent = found.iter().any(|f| f.urgent);
    let mut body: Vec<String> = found
        .iter()
        .take(5)
        .map(|f| format!("{}: {}", sanitize::clean(&f.target), f.reason))
        .collect();
    if found.len() > 5 {
        body.push(format!("and {} more", found.len() - 5));
    }
    let alert = Alert {
        title: if urgent {
            "Possible web shell".into()
        } else {
            "Web scripts changed".into()
        },
        body: body.join(" | "),
    };
    match alerts::send(cfg, host, &alert) {
        Ok(()) => (1, Vec::new()),
        Err(e) => (0, vec![e]),
    }
}

/// Runs until stopped. Needs root.
pub fn run_loop(interval: u64) -> anyhow::Result<u8> {
    if !crate::root::running_as_root() {
        anyhow::bail!(
            "guard watch needs sudo: it reads logins and keeps its notes in /var/lib/guard"
        );
    }
    let wait = Duration::from_secs(interval.clamp(10, 3600));
    println!(
        "Guard is watching. A look every {} seconds. Stop with Ctrl-C.",
        wait.as_secs()
    );
    crate::decoys::supervise();
    crate::tarpit::supervise();
    crate::speed::supervise();
    loop {
        let (sent, failed) = once();
        for f in &failed {
            eprintln!("{f}");
        }
        if sent > 0 {
            println!("{sent} alert(s) sent.");
        }
        std::thread::sleep(wait);
    }
}

/// `guard alerts [--test]`.
pub fn alerts_cmd(test: bool) -> anyhow::Result<u8> {
    if !crate::root::running_as_root() {
        anyhow::bail!("guard alerts needs sudo: the saved address is private to root");
    }
    let cfg = Settings::parse(&std::fs::read_to_string(settings::FILE).unwrap_or_default());
    if !test {
        println!(
            "Channel: {}. Events: {}.",
            cfg.channel,
            if cfg.events.is_empty() {
                "none".into()
            } else {
                cfg.events.join(", ")
            }
        );
        println!("Send a test with: sudo guard alerts --test");
        return Ok(0);
    }
    let host = crate::ui::sysinfo::read().host;
    let a = Alert {
        title: "Test alert".into(),
        body: "If you can read this, alerts from this server reach you.".into(),
    };
    match alerts::send(&cfg, &host, &a) {
        Ok(()) => {
            println!("Test alert sent.");
            Ok(0)
        }
        Err(e) => {
            println!("{e}");
            Ok(1)
        }
    }
}

/// How long ago the watcher last looked, in seconds, if it ever did.
#[must_use]
pub fn heartbeat_age(text: &str) -> Option<u64> {
    let t: u64 = text.trim().parse().ok()?;
    Some(now_secs().saturating_sub(t))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(ports: &[&str], logins: &[&str], disk: u32, cpu: u32) -> Snapshot {
        Snapshot {
            ports: ports.iter().map(|s| (*s).to_owned()).collect(),
            logins: logins.iter().map(|s| (*s).to_owned()).collect(),
            disk_pct: Some(disk),
            cpu_pct: Some(cpu),
        }
    }

    fn all() -> Vec<String> {
        ["login", "port", "disk", "cpu"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    }

    #[test]
    fn first_look_is_baseline_only() {
        let (a, st) = diff(
            None,
            &snap(&["tcp 0.0.0.0:22"], &["root pts/0"], 95, 99),
            &all(),
        );
        assert!(a.is_empty());
        assert!(
            st.disk_high && st.cpu_high,
            "remembered so it does not fire on look two"
        );
        let (a2, _) = diff(
            Some(&st),
            &snap(&["tcp 0.0.0.0:22"], &["root pts/0"], 95, 99),
            &all(),
        );
        assert!(a2.is_empty());
    }

    #[test]
    fn new_login_and_port_alert_once() {
        let (_, base) = diff(
            None,
            &snap(&["tcp 0.0.0.0:22"], &["root pts/0 a"], 10, 10),
            &all(),
        );
        let now = snap(
            &["tcp 0.0.0.0:22", "tcp 0.0.0.0:4444"],
            &["root pts/0 a", "bob pts/1 b"],
            10,
            10,
        );
        let (a, st) = diff(Some(&base), &now, &all());
        let titles: Vec<&str> = a.iter().map(|x| x.title.as_str()).collect();
        assert_eq!(titles, ["New SSH login", "New open port"]);
        assert!(a[1].body.contains("4444"));
        let (again, _) = diff(Some(&st), &now, &all());
        assert!(again.is_empty());
    }

    #[test]
    fn disk_and_cpu_alert_on_crossing_with_hysteresis() {
        let (_, base) = diff(None, &snap(&[], &[], 50, 50), &all());
        let (a, high) = diff(Some(&base), &snap(&[], &[], 91, 95), &all());
        assert_eq!(a.len(), 2);
        let (still, mid) = diff(Some(&high), &snap(&[], &[], 85, 85), &all());
        assert!(
            still.is_empty() && mid.disk_high,
            "85% is not yet back to normal"
        );
        let (_, low) = diff(Some(&mid), &snap(&[], &[], 40, 40), &all());
        assert!(!low.disk_high && !low.cpu_high);
        let (again, _) = diff(Some(&low), &snap(&[], &[], 92, 92), &all());
        assert_eq!(again.len(), 2, "fires again after a recovery");
    }

    #[test]
    fn only_chosen_events_alert() {
        let (_, base) = diff(None, &snap(&[], &[], 10, 10), &[]);
        let (a, _) = diff(
            Some(&base),
            &snap(&["tcp 0.0.0.0:9"], &["x"], 99, 99),
            &["port".to_owned()],
        );
        assert_eq!(a.len(), 1);
    }

    #[test]
    fn state_round_trips_and_parsers_work() {
        let (_, st) = diff(
            None,
            &snap(&["tcp 0.0.0.0:22"], &["root pts/0"], 95, 10),
            &all(),
        );
        assert_eq!(State::parse(&st.render()), st);
        let ss =
            "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nudp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\n";
        assert!(parse_ports(ss).contains("tcp 0.0.0.0:22"));
        let last = "root pts/0 1.2.3.4 Thu Dec 17 10:00:00 2026 still logged in\nreboot system boot 6.1 Thu Dec 17 09:00:00 2026\n\nwtmp begins Mon Dec 1 2026\n";
        assert_eq!(parse_logins(last).len(), 1);
        assert!(heartbeat_age("0\n").unwrap() > 1000);
    }
}

//! Decoys: fake secret files that nothing real uses, and a fake AI service on an unused port.
//! Built into Guard, passive only: nothing here ever attacks back or reaches out.
//!
//! How a touched file is noticed, and the limits:
//! * A planted file gets equal access and change times. The first read moves the access time
//!   (the usual `relatime` rule), and Guard sets the times back after every alert so the next
//!   read is seen too. If the disk is mounted without access times, reads cannot be seen and
//!   Guard says so; changes and deletions are still caught.
//! * Guard cannot tell who read a file. Backup tools and virus scanners that read everything will
//!   trigger a decoy too; leave `/root` out of them or ignore those alerts.
//! * The fake AI service answers like a common model server. Scanners that only look get a
//!   quiet "probe" entry; a try to actually use it (generate text, pull a model) is urgent.
//!   It opens a port to the internet, so it is off until you turn it on.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::sanitize;
use crate::webshell::{self, Finding, Shown};

/// Remembered decoy files (first line `reads<TAB>0|1`, then `path mtime size atime`).
pub const INDEX: &str = "/var/lib/guard/decoys";
/// What touched a decoy file.
pub const FINDINGS: &str = "/var/lib/guard/decoy-findings";
/// What touched the fake AI service.
pub const TRAP_FINDINGS: &str = "/var/lib/guard/trap-findings";
/// Exists while the fake AI service is switched on.
pub const AI_MARKER: &str = "/var/lib/guard/trap-ai-on";
/// `running` or a reason it is not.
pub const TRAP_STATE: &str = "/var/lib/guard/trap-state";
/// Where the fake AI service listens (the common model-server port).
pub const AI_PORT: u16 = 11434;

/// Where decoy files go. A file is planted only if nothing is there yet and its folder exists.
pub const DEFAULT_PATHS: &[&str] = &[
    "/root/.env.backup",
    "/root/.aws/credentials.bak",
    "/root/.ssh/id_rsa.old",
    "/root/db-password.txt",
    "/var/www/.env.bak",
];

const MAX_LIVE: usize = 32;
const MAX_REQUEST: usize = 4096;
const PROBE_QUIET_SECS: u64 = 600;
const USE_QUIET_SECS: u64 = 60;

struct Rng(u64);

impl Rng {
    fn new(seed: &str, salt: &str) -> Self {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in seed.bytes().chain(salt.bytes()) {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        Self(h)
    }
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn text(&mut self, alphabet: &[u8], n: usize) -> String {
        (0..n)
            .map(|_| alphabet[(self.next() % alphabet.len() as u64) as usize] as char)
            .collect()
    }
}

const MIXED: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const UPPER_DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// This server's seed, so decoys differ from one server to the next.
#[must_use]
pub fn seed() -> String {
    std::fs::read_to_string("/etc/machine-id")
        .map(|s| s.trim().to_owned())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "guard".into())
}

/// Fake content for a decoy path. Looks real, opens nothing.
#[must_use]
pub fn content(path: &str, seed: &str) -> String {
    let mut r = Rng::new(seed, path);
    if path.ends_with("credentials.bak") {
        format!(
            "[default]\naws_access_key_id = AKIA{}\naws_secret_access_key = {}\nregion = eu-west-1\n",
            r.text(UPPER_DIGITS, 16),
            r.text(MIXED, 40)
        )
    } else if path.ends_with("id_rsa.old") {
        let mut s = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
        for _ in 0..7 {
            s.push_str(&r.text(B64, 70));
            s.push('\n');
        }
        s.push_str(&r.text(B64, 24));
        s.push_str("==\n-----END OPENSSH PRIVATE KEY-----\n");
        s
    } else if path.ends_with("db-password.txt") {
        format!("mysql root: {}\n", r.text(MIXED, 16))
    } else if path.ends_with(".env.bak") {
        format!(
            "APP_ENV=production\nAPP_KEY=base64:{}=\nDB_PASSWORD={}\nMAIL_PASSWORD={}\n",
            r.text(B64, 43),
            r.text(MIXED, 18),
            r.text(MIXED, 14)
        )
    } else {
        format!(
            "# backup of production settings\nDATABASE_URL=postgres://app:{}@127.0.0.1:5432/app\nSECRET_KEY={}\nSMTP_PASSWORD={}\n",
            r.text(MIXED, 14),
            r.text(MIXED, 40),
            r.text(MIXED, 12)
        )
    }
}

/// Size, change time and access time of a file as last remembered.
type Sig = (i64, u64, i64);

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Index {
    reads_visible: bool,
    entries: BTreeMap<String, Sig>,
}

fn read_index(file: &Path) -> Index {
    let text = std::fs::read_to_string(file).unwrap_or_default();
    let mut idx = Index::default();
    for l in text.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        match f.as_slice() {
            ["reads", v] => idx.reads_visible = *v == "1",
            [p, m, s, a] => {
                if let (Ok(m), Ok(s), Ok(a)) = (m.parse(), s.parse(), a.parse()) {
                    idx.entries.insert((*p).to_owned(), (m, s, a));
                }
            }
            _ => {}
        }
    }
    idx
}

fn write_index(file: &Path, idx: &Index) {
    let mut text = format!("reads\t{}\n", u8::from(idx.reads_visible));
    for (p, (m, s, a)) in &idx.entries {
        if !p.contains(['\t', '\n']) {
            text.push_str(&format!("{p}\t{m}\t{s}\t{a}\n"));
        }
    }
    write_private(file, &text);
}

fn write_private(path: &Path, text: &str) {
    if let Some(d) = path.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
    {
        if f.write_all(text.as_bytes()).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

fn set_both_times(path: &Path, secs: i64) -> std::io::Result<()> {
    let t = UNIX_EPOCH + Duration::from_secs(u64::try_from(secs).unwrap_or(0));
    let f = std::fs::OpenOptions::new().write(true).open(path)?;
    f.set_times(std::fs::FileTimes::new().set_accessed(t).set_modified(t))
}

fn sig_of(path: &Path) -> std::io::Result<Sig> {
    let md = std::fs::symlink_metadata(path)?;
    Ok((md.mtime(), md.len(), md.atime()))
}

fn write_decoy(path: &Path, text: &str, now: SystemTime) -> std::io::Result<Sig> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(text.as_bytes())?;
    drop(f);
    let secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0);
    set_both_times(path, secs)?;
    sig_of(path)
}

/// Plants decoys at `defs` where nothing is yet. Returns one line of result per path.
pub fn plant_into(
    defs: &[String],
    seed: &str,
    index: &Path,
    now: SystemTime,
) -> Vec<(String, String)> {
    let mut idx = read_index(index);
    let mut out = Vec::new();
    let mut tested = false;
    for p in defs {
        let path = Path::new(p);
        if idx.entries.contains_key(p) && path.symlink_metadata().is_ok() {
            out.push((p.clone(), "already planted".into()));
        } else if path.symlink_metadata().is_ok() {
            out.push((p.clone(), "skipped: a file is already there".into()));
        } else if !path.parent().is_some_and(Path::is_dir) {
            out.push((p.clone(), "skipped: the folder does not exist".into()));
        } else {
            // Look like an old backup, and keep the read test far from "now".
            let days = 3 + Rng::new(seed, &format!("age{p}")).next() % 50;
            let planted_at = now
                .checked_sub(Duration::from_secs(86_400 * days))
                .unwrap_or(now);
            match write_decoy(path, &content(p, seed), planted_at) {
                Ok(sig) => {
                    idx.entries.insert(p.clone(), sig);
                    out.push((p.clone(), "planted".into()));
                    if !tested {
                        tested = true;
                        // Read it once: if the access time does not move, reads cannot be seen on this disk.
                        let mut b = [0_u8; 1];
                        let _ = std::fs::File::open(path).and_then(|mut f| f.read(&mut b));
                        idx.reads_visible = sig_of(path).is_ok_and(|s| s.2 != sig.2);
                        let _ = set_both_times(path, sig.0);
                    }
                }
                Err(e) => out.push((p.clone(), format!("failed: {e}"))),
            }
        }
    }
    write_index(index, &idx);
    out
}

/// Compares the decoy files with the index. Re-arms the read tripwire after each alert.
pub fn look(index: &Path) -> Vec<Finding> {
    let mut idx = read_index(index);
    let mut out = Vec::new();
    let mut changed = false;
    for (p, (m, s, a)) in idx.entries.clone() {
        let path = Path::new(&p);
        let why = match std::fs::symlink_metadata(path) {
            Err(_) => {
                idx.entries.remove(&p);
                changed = true;
                "a decoy file was deleted or moved"
            }
            Ok(md) if !md.is_file() => {
                idx.entries.remove(&p);
                changed = true;
                "a decoy file was replaced by something else"
            }
            Ok(md) if md.mtime() != m || md.len() != s => {
                idx.entries
                    .insert(p.clone(), (md.mtime(), md.len(), md.mtime()));
                let _ = set_both_times(path, md.mtime());
                changed = true;
                "a decoy file was changed"
            }
            Ok(md) if idx.reads_visible && md.atime() != a => {
                let _ = set_both_times(path, m);
                "a decoy file was read or copied"
            }
            Ok(_) => continue,
        };
        out.push(Finding {
            kind: "decoy".into(),
            target: sanitize::clean(&p),
            reason: why.into(),
            urgent: true,
        });
    }
    if changed {
        write_index(index, &idx);
    }
    out
}

/// Removes every planted decoy file and forgets them. Returns how many files were deleted.
pub fn remove_all(index: &Path) -> usize {
    let idx = read_index(index);
    let mut n = 0;
    for p in idx.entries.keys() {
        if std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
            && std::fs::remove_file(p).is_ok()
        {
            n += 1;
        }
    }
    let _ = std::fs::remove_file(index);
    n
}

// ---------- the fake AI service ----------

/// Pulls the method, path and user agent out of the start of an HTTP request.
#[must_use]
pub fn parse_request(buf: &[u8]) -> Option<(String, String, String)> {
    let text = String::from_utf8_lossy(buf);
    let mut lines = text.split("\r\n");
    let mut first = lines.next()?.split_whitespace();
    let method = first.next()?;
    let path = first.next()?;
    if !first.next()?.starts_with("HTTP/")
        || !path.starts_with('/')
        || method.len() > 8
        || !method.bytes().all(|b| b.is_ascii_uppercase())
    {
        return None;
    }
    let ua = lines
        .find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                .map(|(_, v)| v.trim().to_owned())
        })
        .unwrap_or_default();
    let cap = |s: &str, n: usize| {
        sanitize::clean(s)
            .replace('\t', " ")
            .chars()
            .take(n)
            .collect::<String>()
    };
    Some((method.to_owned(), cap(path, 100), cap(&ua, 60)))
}

/// True for requests that try to use the service, not just look at it.
#[must_use]
pub fn is_use(method: &str, path: &str) -> bool {
    let p = path.split('?').next().unwrap_or("");
    method == "POST"
        || p.starts_with("/mcp")
        || p.starts_with("/api/pull")
        || p.starts_with("/api/generate")
        || p.starts_with("/api/chat")
}

const MODELS: &[&str] = &[
    "llama3.1:8b",
    "mistral:7b",
    "qwen2.5:7b",
    "gemma2:9b",
    "deepseek-r1:7b",
    "phi3:mini",
];

/// The reply for a request: status, content type, body. Different models per server.
#[must_use]
pub fn answer(method: &str, path: &str, seed: &str) -> (u16, &'static str, String) {
    let mut r = Rng::new(seed, "ai");
    let model = MODELS[(r.next() % MODELS.len() as u64) as usize];
    let size = 3_000_000_000 + r.next() % 2_000_000_000;
    let p = path.split('?').next().unwrap_or("");
    match (method, p) {
        ("GET" | "HEAD", "/") => (200, "text/plain; charset=utf-8", "Ollama is running".into()),
        ("GET", "/api/version") => (200, "application/json", "{\"version\":\"0.5.4\"}".into()),
        ("GET", "/api/tags") => (
            200,
            "application/json",
            format!(
                "{{\"models\":[{{\"name\":\"{model}\",\"model\":\"{model}\",\"size\":{size}}}]}}"
            ),
        ),
        ("GET", "/v1/models") => (
            200,
            "application/json",
            format!(
                "{{\"object\":\"list\",\"data\":[{{\"id\":\"{model}\",\"object\":\"model\",\"owned_by\":\"library\"}}]}}"
            ),
        ),
        (_, _) if is_use(method, path) => (
            503,
            "application/json",
            "{\"error\":\"model is loading, try again shortly\"}".into(),
        ),
        _ => (404, "application/json", "{\"error\":\"not found\"}".into()),
    }
}

fn hit_line(ip: IpAddr, method: &str, path: &str, ua: &str, used: bool, stolen: bool) -> String {
    format!(
        "{ip}\t{method}\t{path}\t{ua}\t{}\t{}",
        u8::from(used || stolen),
        u8::from(stolen)
    )
}

/// Every password or key a decoy file on this server holds (long runs of letters and digits, never the file names).
/// A visitor who presents one of these got it from a decoy file here: nobody else has them.
#[must_use]
pub fn decoy_secrets(seed: &str) -> Vec<String> {
    let mut out = std::collections::BTreeSet::new();
    for path in DEFAULT_PATHS {
        for line in content(path, seed).lines() {
            if line.starts_with("-----") {
                continue;
            }
            for run in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '/')) {
                if run.len() >= 14 && run.bytes().any(|b| b.is_ascii_digit()) {
                    out.insert(run.to_owned());
                }
            }
        }
    }
    out.into_iter().collect()
}

/// True when the start of a request carries one of the decoy secrets.
#[must_use]
pub fn carries_secret(request: &[u8], secrets: &[String]) -> bool {
    let text = String::from_utf8_lossy(request);
    secrets.iter().any(|s| text.contains(s.as_str()))
}

fn handle(mut s: TcpStream, seed: &str, secrets: &[String]) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
    let Ok(peer) = s.peer_addr() else { return };
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 512];
    while buf.len() < MAX_REQUEST && !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let line = match parse_request(&buf) {
        Some((m, p, ua)) => {
            let (code, ctype, body) = answer(&m, &p, seed);
            let head = format!(
                "HTTP/1.1 {code} {}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                if code == 200 { "OK" } else { "Error" },
                body.len()
            );
            let _ = s.write_all(head.as_bytes());
            if m != "HEAD" {
                let _ = s.write_all(body.as_bytes());
            }
            hit_line(
                peer.ip(),
                &m,
                &p,
                &ua,
                is_use(&m, &p),
                carries_secret(&buf, secrets),
            )
        }
        None => hit_line(
            peer.ip(),
            "-",
            "(not a web request)",
            "",
            false,
            carries_secret(&buf, secrets),
        ),
    };
    if writeln!(std::io::stdout(), "{line}")
        .and_then(|()| std::io::stdout().flush())
        .is_err()
    {
        std::process::exit(1);
    }
}

/// `guard trap-serve --port N`: runs unprivileged, answers, prints one line per visit.
pub fn serve(port: u16) -> anyhow::Result<u8> {
    let listener = TcpListener::bind(("0.0.0.0", port))?;
    let seed = seed();
    let secrets = Arc::new(decoy_secrets(&seed));
    let live = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(s) = conn else { continue };
        if live.load(Ordering::SeqCst) >= MAX_LIVE {
            continue;
        }
        live.fetch_add(1, Ordering::SeqCst);
        let (live2, seed2, secrets2) = (Arc::clone(&live), seed.clone(), Arc::clone(&secrets));
        std::thread::spawn(move || {
            handle(s, &seed2, &secrets2);
            live2.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(0)
}

/// Turns one visit line into a finding, unless the same visit was reported a moment ago.
pub fn on_hit(line: &str, seen: &mut BTreeMap<String, u64>, now: u64) -> Option<Finding> {
    let f: Vec<&str> = line.split('\t').collect();
    let (ip, method, path, ua, used, stolen) = match f.as_slice() {
        [ip, method, path, ua, used] => (ip, method, path, ua, used, &"0"),
        [ip, method, path, ua, used, stolen] => (ip, method, path, ua, used, stolen),
        _ => return None,
    };
    ip.parse::<IpAddr>().ok()?;
    let stolen = *stolen == "1";
    let used = *used == "1" || stolen;
    let key = format!("{ip} {method} {path}");
    let quiet = if used {
        USE_QUIET_SECS
    } else {
        PROBE_QUIET_SECS
    };
    if seen
        .get(&key)
        .is_some_and(|t| now.saturating_sub(*t) < quiet)
    {
        return None;
    }
    if seen.len() > 1000 {
        seen.clear();
    }
    seen.insert(key.clone(), now);
    let ua = if ua.is_empty() {
        "no user agent".to_owned()
    } else {
        sanitize::clean(ua)
    };
    Some(Finding {
        kind: "trap".into(),
        target: sanitize::clean(&key),
        reason: if stolen {
            format!(
                "someone presented a password or key that exists only in a decoy file on this server, so they read it from here ({ua})"
            )
        } else if used {
            format!("someone tried to use the fake AI service ({ua})")
        } else {
            format!("a scanner looked at the fake AI service ({ua})")
        },
        urgent: used,
    })
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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
        .arg("trap-serve")
        .arg("--port")
        .arg(AI_PORT.to_string())
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
}

fn read_visits(out: std::process::ChildStdout) {
    use std::io::BufRead;
    let mut seen = BTreeMap::new();
    for line in std::io::BufReader::new(out.take(1 << 24))
        .lines()
        .map_while(Result::ok)
    {
        let Some(finding) = on_hit(&line, &mut seen, now_secs()) else {
            continue;
        };
        webshell::record(std::slice::from_ref(&finding), Path::new(TRAP_FINDINGS));
        if finding.urgent {
            if let Some(ip) = line
                .split('\t')
                .next()
                .and_then(|s| s.parse::<IpAddr>().ok())
            {
                crate::trapblock::block(ip);
            }
            crate::watch::send_event_alert(
                "decoy",
                "Fake AI service used",
                &format!("{}: {}", finding.target, finding.reason),
            );
        }
    }
}

/// Keeps the fake AI service running while its marker exists. Called once by `guard watch`.
pub fn supervise() {
    std::thread::spawn(|| {
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let mut child: Option<std::process::Child> = None;
        loop {
            let want = Path::new(AI_MARKER).exists();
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
                                Path::new(TRAP_STATE),
                                &format!(
                                    "not running: could not listen on port {AI_PORT} (in use?)\n"
                                ),
                            );
                        } else {
                            write_private(Path::new(TRAP_STATE), "running\n");
                            child = Some(c);
                        }
                    }
                    Err(e) => write_private(Path::new(TRAP_STATE), &format!("not running: {e}\n")),
                }
            }
            if !want {
                let _ = std::fs::remove_file(TRAP_STATE);
            }
            std::thread::sleep(Duration::from_secs(10));
        }
    });
}

/// One watcher look at the decoy files: write findings, return the urgent ones.
pub fn files_round() -> Vec<Finding> {
    let found = look(Path::new(INDEX));
    webshell::record(&found, Path::new(FINDINGS));
    found
}

// ---------- what the Traps page shows ----------

/// A planted file and whether it is still as planted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Planted {
    /// Where it is.
    pub path: String,
    /// True if it is still there and unchanged.
    pub intact: bool,
}

/// Everything the Traps page needs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Decoy files Guard planted.
    pub files: Vec<Planted>,
    /// Paths Guard would plant.
    pub would_plant: Vec<String>,
    /// Whether reads of a decoy can be noticed on this disk.
    pub reads_visible: bool,
    /// Fake AI service switched on.
    pub ai_on: bool,
    /// Its port.
    pub ai_port: u16,
    /// `running` or why not (empty when off).
    pub ai_state: String,
    /// Newest first.
    pub findings: Vec<Shown>,
    /// When the last practice attack ran (unix seconds); 0 if never.
    #[serde(default)]
    pub drill_at: u64,
    /// Each step of the last practice attack and `pass`, `fail` or `skip`.
    #[serde(default)]
    pub drill_steps: Vec<(String, String)>,
}

/// Reads the state from disk (changes nothing).
#[must_use]
pub fn status() -> Status {
    let idx = read_index(Path::new(INDEX));
    let files = idx
        .entries
        .iter()
        .map(|(p, (m, s, _))| Planted {
            path: sanitize::clean(p),
            intact: std::fs::symlink_metadata(p)
                .is_ok_and(|md| md.is_file() && md.mtime() == *m && md.len() == *s),
        })
        .collect();
    let mut findings =
        webshell::overview(Path::new(FINDINGS), Path::new("/nonexistent"), &[]).findings;
    findings.extend(
        webshell::overview(Path::new(TRAP_FINDINGS), Path::new("/nonexistent"), &[]).findings,
    );
    findings.sort_by(|a, b| b.time.cmp(&a.time));
    findings.truncate(30);
    let on = Path::new(AI_MARKER).exists();
    let (drill_at, drill_steps) =
        crate::drill::last(Path::new(crate::drill::LAST)).unwrap_or((0, Vec::new()));
    Status {
        drill_at,
        drill_steps,
        files,
        would_plant: DEFAULT_PATHS.iter().map(|s| (*s).to_owned()).collect(),
        reads_visible: idx.reads_visible,
        ai_on: on,
        ai_port: AI_PORT,
        ai_state: if on {
            sanitize::clean(
                std::fs::read_to_string(TRAP_STATE)
                    .unwrap_or_default()
                    .trim(),
            )
        } else {
            String::new()
        },
        findings,
    }
}

/// `guard decoys plant|remove|status|ai-on|ai-off`. Needs root.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["status"] => println!("{}", serde_json::to_string(&status())?),
        ["plant"] => {
            let defs: Vec<String> = DEFAULT_PATHS.iter().map(|s| (*s).to_owned()).collect();
            for (p, r) in plant_into(&defs, &seed(), Path::new(INDEX), SystemTime::now()) {
                println!("{p}: {r}");
            }
        }
        ["remove"] => println!("Removed {} decoy file(s).", remove_all(Path::new(INDEX))),
        ["ai-on"] => {
            write_private(Path::new(AI_MARKER), "on\n");
            println!(
                "The fake AI service is on (port {AI_PORT}). The watcher starts it within seconds."
            );
        }
        ["ai-off"] => {
            let _ = std::fs::remove_file(AI_MARKER);
            println!("The fake AI service is off.");
        }
        ["ssh-on"] => println!("{}", crate::tarpit::set(true)),
        ["ssh-off"] => println!("{}", crate::tarpit::set(false)),
        _ => anyhow::bail!(
            "usage: guard decoys plant | remove | status | ai-on | ai-off | ssh-on | ssh-off"
        ),
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("guard-decoy-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn content_is_stable_per_server_and_differs_between_servers() {
        assert_eq!(
            content("/root/.env.backup", "a"),
            content("/root/.env.backup", "a")
        );
        assert_ne!(
            content("/root/.env.backup", "a"),
            content("/root/.env.backup", "b")
        );
        let aws = content("/root/.aws/credentials.bak", "a");
        assert!(aws.contains("AKIA") && aws.contains("aws_secret_access_key"));
        assert!(
            content("/root/.ssh/id_rsa.old", "a")
                .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
        );
        assert!(content("/var/www/.env.bak", "a").contains("APP_KEY=base64:"));
    }

    #[test]
    fn plant_skips_existing_files_and_missing_folders() {
        let d = tmp("plant");
        std::fs::write(d.join("real.env"), "keep me").unwrap();
        let idx = d.join("index");
        let defs = vec![
            d.join("real.env").to_string_lossy().into_owned(),
            d.join("new.env.bak").to_string_lossy().into_owned(),
            d.join("nope/x.txt").to_string_lossy().into_owned(),
        ];
        let r = plant_into(&defs, "s", &idx, SystemTime::now());
        assert!(r[0].1.starts_with("skipped: a file"));
        assert_eq!(r[1].1, "planted");
        assert!(r[2].1.contains("folder"));
        assert_eq!(
            std::fs::read_to_string(d.join("real.env")).unwrap(),
            "keep me"
        );
        assert_eq!(
            plant_into(&defs, "s", &idx, SystemTime::now())[1].1,
            "already planted"
        );
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn touching_a_decoy_is_noticed_once_and_the_tripwire_rearms() {
        let d = tmp("look");
        let f = d.join("db-password.txt");
        let p = f.to_string_lossy().into_owned();
        let idx = d.join("index");
        plant_into(std::slice::from_ref(&p), "s", &idx, SystemTime::now());
        assert!(look(&idx).is_empty(), "nothing touched yet");
        let reads = read_index(&idx).reads_visible;
        if reads {
            let _ = std::fs::read_to_string(&f).unwrap();
            let hit = look(&idx);
            assert_eq!(hit.len(), 1, "{hit:?}");
            assert!(hit[0].reason.contains("read") && hit[0].urgent);
            assert!(look(&idx).is_empty(), "reported once");
            let _ = std::fs::read_to_string(&f).unwrap();
            assert_eq!(look(&idx).len(), 1, "re-armed: the next read is seen too");
        }
        std::fs::write(&f, "different").unwrap();
        let hit = look(&idx);
        assert!(hit.iter().any(|h| h.reason.contains("changed")), "{hit:?}");
        std::fs::remove_file(&f).unwrap();
        assert!(look(&idx).iter().any(|h| h.reason.contains("deleted")));
        assert!(look(&idx).is_empty());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn remove_deletes_only_planted_files() {
        let d = tmp("remove");
        let a = d.join("a.txt");
        let idx = d.join("index");
        plant_into(
            &[a.to_string_lossy().into_owned()],
            "s",
            &idx,
            SystemTime::now(),
        );
        std::fs::write(d.join("keep.txt"), "x").unwrap();
        assert_eq!(remove_all(&idx), 1);
        assert!(!a.exists() && d.join("keep.txt").exists() && !idx.exists());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn requests_are_parsed_and_cleaned() {
        let (m, p, ua) = parse_request(
            b"GET /api/tags?x=1 HTTP/1.1\r\nHost: a\r\nUser-Agent: curl/8\x1b[31m\ttab\r\n\r\n",
        )
        .unwrap();
        assert_eq!((m.as_str(), p.as_str()), ("GET", "/api/tags?x=1"));
        assert!(!ua.contains('\u{1b}') && !ua.contains('\t'));
        assert!(parse_request(b"\x16\x03\x01 binary").is_none());
        assert!(parse_request(b"get / HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_request(b"GET nothttp HTTP/1.1\r\n\r\n").is_none());
    }

    #[test]
    fn answers_look_like_a_model_server_and_use_is_told_apart() {
        assert_eq!(answer("GET", "/", "s").2, "Ollama is running");
        let (code, _, body) = answer("GET", "/api/tags", "s");
        assert!(code == 200 && body.contains("\"models\""));
        assert_ne!(
            answer("GET", "/api/tags", "s").2,
            answer("GET", "/api/tags", "other-server")
                .2
                .replace("other", ""),
            "model name varies by server"
        );
        assert_eq!(answer("POST", "/v1/chat/completions", "s").0, 503);
        assert_eq!(answer("GET", "/whatever", "s").0, 404);
        assert!(
            is_use("POST", "/x")
                && is_use("GET", "/api/pull")
                && is_use("GET", "/mcp/sse")
                && !is_use("GET", "/api/tags")
        );
    }

    #[test]
    fn repeated_visits_are_quiet_and_use_is_urgent() {
        let mut seen = BTreeMap::new();
        let probe = "203.0.113.9\tGET\t/api/tags\tcurl/8\t0";
        let f = on_hit(probe, &mut seen, 1000).unwrap();
        assert!(!f.urgent && f.reason.contains("looked at"));
        assert!(
            on_hit(probe, &mut seen, 1100).is_none(),
            "same probe within 10 minutes"
        );
        assert!(on_hit(probe, &mut seen, 1700).is_some());
        let used = "203.0.113.9\tPOST\t/api/generate\t\t1";
        let f = on_hit(used, &mut seen, 1000).unwrap();
        assert!(f.urgent && f.reason.contains("no user agent"));
        assert!(on_hit("not an ip\tGET\t/\t\t0", &mut seen, 1).is_none());
        assert!(on_hit("garbage", &mut seen, 1).is_none());
    }

    #[test]
    fn the_server_answers_over_a_real_socket() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            handle(s, "s", &[]);
        });
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(b"GET /api/tags HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        let mut reply = String::new();
        c.read_to_string(&mut reply).unwrap();
        assert!(
            reply.starts_with("HTTP/1.1 200") && reply.contains("\"models\""),
            "{reply}"
        );
        t.join().unwrap();
    }
}

#[cfg(test)]
mod stolen_tests {
    use super::*;

    #[test]
    fn a_secret_from_a_decoy_file_is_recognised_and_a_guess_is_not() {
        let secrets = decoy_secrets("seed-one");
        assert!(secrets.len() >= 6, "{secrets:?}");
        let key = content("/root/.aws/credentials.bak", "seed-one");
        let secret = key
            .lines()
            .find(|l| l.starts_with("aws_secret_access_key"))
            .unwrap()
            .rsplit(' ')
            .next()
            .unwrap()
            .to_owned();
        let req = format!("GET /api/tags HTTP/1.1\r\nAuthorization: Bearer {secret}\r\n\r\n");
        assert!(carries_secret(req.as_bytes(), &secrets));
        assert!(!carries_secret(
            b"GET /api/tags HTTP/1.1\r\nAuthorization: Bearer sk-abcdefghijklmnop1234\r\n\r\n",
            &secrets
        ));
        assert!(
            !decoy_secrets("seed-two")
                .iter()
                .any(|s| secrets.contains(s)),
            "another server has other secrets"
        );
    }

    #[test]
    fn a_stolen_secret_is_urgent_even_on_a_plain_page_view() {
        let mut seen = BTreeMap::new();
        let line = hit_line(
            "203.0.113.9".parse().unwrap(),
            "GET",
            "/api/tags",
            "curl/8",
            false,
            true,
        );
        let f = on_hit(&line, &mut seen, 100).unwrap();
        assert!(f.urgent && f.reason.contains("only in a decoy file"));
        let calm = hit_line(
            "203.0.113.9".parse().unwrap(),
            "GET",
            "/",
            "curl/8",
            false,
            false,
        );
        assert!(!on_hit(&calm, &mut BTreeMap::new(), 100).unwrap().urgent);
    }
}

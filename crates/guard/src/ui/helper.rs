//! Root helper: the only part of the UI that can change the server. It accepts a
//! fixed list of operations over a local socket and re-runs this same binary.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use crate::profile::PERSONAL_MODULES;

/// Largest answer the helper hands back.
const MAX_ANSWER: usize = 2 * 1024 * 1024;
const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// What the helper returned for one operation.
#[derive(Debug, Clone)]
pub struct Answer {
    pub exit: i32,
    pub body: String,
}

/// How the web process asks for work. Tests plug in a fake.
pub trait Backend: Send + Sync {
    fn call(&self, op: &str, args: &[&str]) -> Result<Answer, String>;
}

/// Web-side client for the helper socket.
pub struct SocketBackend {
    pub path: PathBuf,
    pub token: String,
}

impl Backend for SocketBackend {
    fn call(&self, op: &str, args: &[&str]) -> Result<Answer, String> {
        let mut stream =
            UnixStream::connect(&self.path).map_err(|e| format!("helper not reachable: {e}"))?;
        let mut line = format!("{}\t{op}", self.token);
        for a in args {
            line.push('\t');
            line.push_str(a);
        }
        line.push('\n');
        stream
            .write_all(line.as_bytes())
            .map_err(|e| e.to_string())?;
        let mut reader = BufReader::new(stream);
        let mut first = String::new();
        reader.read_line(&mut first).map_err(|e| e.to_string())?;
        let mut body = String::new();
        reader
            .take(MAX_ANSWER as u64)
            .read_to_string(&mut body)
            .map_err(|e| e.to_string())?;
        let first = first.trim_end();
        if let Some(rest) = first.strip_prefix("OK ") {
            let exit = rest.parse().unwrap_or(-1);
            Ok(Answer { exit, body })
        } else {
            Err(first.strip_prefix("ERR ").unwrap_or(first).to_owned())
        }
    }
}

/// Plan hash used so apply only runs the plan the owner saw.
#[must_use]
pub fn plan_hash(text: &str) -> String {
    let mut h = DefaultHasher::new();
    text.hash(&mut h);
    format!("{:016x}", h.finish())
}

/// Deadman argument for a module: lockout modules get a timer.
#[must_use]
pub fn deadman_for(module: &str) -> &'static str {
    if module == "ssh.server" || module == "firewall.inbound" {
        "5m"
    } else {
        "off"
    }
}

static RUN_COUNTER: AtomicU32 = AtomicU32::new(0);

/// Words `guard apply` prints once a change is live and waiting for confirm.
const PENDING_MARKERS: [&str; 2] = ["waiting for a confirm", "Changes are live"];

fn run_guard(exe: &Path, args: &[&str]) -> Result<Answer, String> {
    run_timed(exe, args, 120, false)
}

/// Runs guard with output in a file. Gives up after `secs` (child killed),
/// except for apply (`pending_ok`): once the change is live and waiting for
/// confirm, returns exit 4 and leaves the child running.
fn run_timed(exe: &Path, args: &[&str], secs: u64, pending_ok: bool) -> Result<Answer, String> {
    let n = RUN_COUNTER.fetch_add(1, Ordering::SeqCst);
    // The helper runs as root and keeps scratch files in /run. A non-root run (the unit tests) uses the temp folder.
    let dir = if crate::root::running_as_root() {
        PathBuf::from("/run")
    } else {
        std::env::temp_dir()
    };
    let path = dir.join(format!("guard-ui-{}-{n}.out", std::process::id()));
    let file = std::fs::File::create(&path).map_err(|e| format!("no scratch file: {e}"))?;
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    let mut child = Command::new(exe)
        .args(args)
        .env("PATH", SAFE_PATH)
        .stdin(Stdio::null())
        .stdout(file.try_clone().map_err(|e| e.to_string())?)
        .stderr(file)
        .spawn()
        .map_err(|e| format!("could not run guard: {e}"))?;
    let started = Instant::now();
    let read = |p: &Path| std::fs::read_to_string(p).unwrap_or_default();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let body = read(&path);
                let _ = std::fs::remove_file(&path);
                return Ok(Answer {
                    exit: status.code().unwrap_or(-1),
                    body,
                });
            }
            Ok(None) => {}
            Err(e) => return Err(e.to_string()),
        }
        if pending_ok {
            let body = read(&path);
            if PENDING_MARKERS.iter().any(|m| body.contains(m)) {
                std::thread::spawn(move || {
                    let _ = child.wait();
                    let _ = std::fs::remove_file(&path);
                });
                return Ok(Answer { exit: 4, body });
            }
        }
        if started.elapsed() > Duration::from_secs(secs) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(&path);
            return Err("That took too long and was stopped.".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn known_addon(id: &str, action: &str) -> bool {
    crate::addons::IDS.contains(&id) && crate::addons::Action::parse(action).is_some()
}

/// Starts a job that keeps running if the UI stops (own process group).
fn spawn_detached(exe: &Path, args: &[&str]) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    let mut child = Command::new(exe)
        .args(args)
        .env("PATH", SAFE_PATH)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|e| format!("could not start the job: {e}"))?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

fn known_module(m: &str) -> bool {
    PERSONAL_MODULES.contains(&m)
}

/// Runs one whitelisted operation. Anything else is refused.
pub fn execute(exe: &Path, op: &str, args: &[&str]) -> Result<Answer, String> {
    match (op, args) {
        ("check", []) => run_guard(exe, &["--json", "check"]),
        ("history", []) => run_guard(exe, &["history"]),
        ("undo", []) => run_guard(exe, &["undo", "--last"]),
        ("plan", [m]) if known_module(m) => run_guard(exe, &["plan", "--module", m]),
        ("apply", [m, hash]) if known_module(m) => {
            let plan = run_guard(exe, &["plan", "--module", m])?;
            if plan_hash(&plan.body) != *hash {
                return Err("The plan changed since you looked at it. Open the fix again.".into());
            }
            run_timed(
                exe,
                &["apply", "--module", m, "--deadman", deadman_for(m), "--yes"],
                180,
                true,
            )
        }
        ("settings", []) => Ok(Answer {
            exit: 0,
            body: std::fs::read_to_string(super::settings::FILE).unwrap_or_default(),
        }),
        ("settings_set", a) => {
            let s = super::settings::Settings::from_args(a)?;
            super::settings::save(Path::new(super::settings::FILE), &s)?;
            Ok(Answer {
                exit: 0,
                body: String::new(),
            })
        }
        ("addon_plan", [id, action]) if known_addon(id, action) => {
            let a = run_guard(exe, &["addon", "plan", action, id])?;
            if a.exit == 0 {
                Ok(a)
            } else {
                Err(a.body.trim().to_owned())
            }
        }
        ("addon_run", [id, action, hash]) if known_addon(id, action) => {
            let plan = run_guard(exe, &["addon", "plan", action, id])?;
            if plan.exit != 0 {
                return Err(plan.body.trim().to_owned());
            }
            if plan_hash(&plan.body) != *hash {
                return Err("The plan changed since you looked at it. Open it again.".into());
            }
            spawn_detached(exe, &["addon", "run", action, id])?;
            Ok(Answer {
                exit: 0,
                body: String::new(),
            })
        }
        ("addon_status", [id]) if crate::addons::IDS.contains(id) => {
            run_guard(exe, &["addon", "status", id])
        }
        ("addon_data", [id]) if crate::addons::IDS.contains(id) => run_timed(
            exe,
            &["addon", "data", id],
            if *id == "aide" { 290 } else { 25 },
            false,
        ),
        ("addon_accept", [id]) if *id == "aide" => {
            run_timed(exe, &["addon", "accept", id], 290, false)
        }
        ("addon_unblock", [id, ip])
            if *id == "crowdsec" && ip.parse::<std::net::IpAddr>().is_ok() =>
        {
            run_timed(exe, &["addon", "unblock", id, ip], 25, false)
        }
        ("watch_service", [action]) if ["install", "remove", "status"].contains(action) => {
            run_timed(exe, &["watch-service", action], 90, false)
        }
        ("updates_status", []) => run_timed(exe, &["updates", "status"], 90, false),
        ("updates_refresh", []) => run_timed(exe, &["updates", "refresh"], 170, false),
        ("speed_status", []) => run_timed(exe, &["speed", "status"], 25, false),
        ("speed_set", [c, m])
            if c.len() <= 3
                && m.len() <= 2
                && c.bytes().chain(m.bytes()).all(|b| b.is_ascii_digit()) =>
        {
            run_timed(exe, &["speed", "set", c, m], 25, false)
        }
        ("decoys_status", []) => run_timed(exe, &["decoys", "status"], 25, false),
        ("decoys_do", [action]) if ["plant", "remove", "ai-on", "ai-off"].contains(action) => {
            run_timed(exe, &["decoys", action], 25, false)
        }
        ("secrets_plan", []) => run_timed(exe, &["secrets", "plan"], 60, false),
        ("secrets_lock", [hash])
            if !hash.is_empty() && hash.chars().all(|c| c.is_ascii_hexdigit()) =>
        {
            run_timed(exe, &["secrets", "lock", hash], 60, false)
        }
        ("codewatch_status", []) => run_timed(exe, &["codewatch", "status"], 20, false),
        ("codewatch_on", folders)
            if !folders.is_empty()
                && folders.len() <= 10
                && folders.iter().all(|p| {
                    p.starts_with('/')
                        && p.len() <= 200
                        && p.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b))
                }) =>
        {
            let mut a = vec!["codewatch", "on"];
            a.extend(folders.iter().copied());
            run_timed(exe, &a, 30, false)
        }
        ("codewatch_off", []) => run_timed(exe, &["codewatch", "off"], 20, false),
        ("codewatch_scan", []) => run_timed(exe, &["codewatch", "scan"], 400, false),
        ("cves_last", []) => run_timed(exe, &["cves", "last", "--json"], 20, false),
        ("containers_last", []) => run_timed(exe, &["containers", "last", "--json"], 20, false),
        ("containers_check", []) => run_timed(exe, &["containers", "check", "--json"], 100, false),
        ("containers_scan", []) => run_timed(exe, &["containers", "scan", "--json"], 290, false),
        ("domain_last", []) => run_timed(exe, &["domain", "last", "--json"], 20, false),
        ("domain_check", [d]) if crate::domaincheck::valid_domain(d) => {
            run_timed(exe, &["domain", "check", d, "--json"], 120, false)
        }
        ("domain_check", [d, sel])
            if crate::domaincheck::valid_domain(d)
                && sel
                    .split(',')
                    .all(|x| crate::domaincheck::valid_selector(x.trim())) =>
        {
            run_timed(
                exe,
                &["domain", "check", d, "--selectors", sel, "--json"],
                120,
                false,
            )
        }
        ("compliance_run", [id]) if crate::compliance::profile(id).is_some() => {
            run_timed(exe, &["compliance", "run", id, "--json"], 120, false)
        }
        ("anomaly_last", []) => run_timed(exe, &["anomaly", "last", "--json"], 20, false),
        ("anomaly_scan", []) => run_timed(exe, &["anomaly", "scan", "--json"], 60, false),
        ("digest_preview", [k]) if ["daily", "weekly"].contains(k) => {
            run_timed(exe, &["digest", "preview", k], 120, false)
        }
        ("digest_send", [k]) if ["daily", "weekly"].contains(k) => {
            run_timed(exe, &["digest", "send", k], 120, false)
        }
        ("incident_list", []) => run_timed(exe, &["incident", "list"], 20, false),
        ("incident_save", []) => run_timed(exe, &["incident", "save"], 200, false),
        ("incident_report", [id]) if crate::incident::valid_id(id) => {
            run_timed(exe, &["incident", "report", id], 60, false)
        }
        ("fim_status", []) => run_timed(exe, &["fim", "status"], 20, false),
        ("fim_last", []) => run_timed(exe, &["fim", "last", "--json"], 20, false),
        ("fim_check", []) => run_timed(exe, &["fim", "check", "--json"], 280, false),
        ("fim_accept", []) => run_timed(exe, &["fim", "accept"], 280, false),
        ("fim_stop", []) => run_timed(exe, &["fim", "stop"], 20, false),
        ("fim_start", sets)
            if !sets.is_empty()
                && sets
                    .iter()
                    .all(|s| crate::fim::SETS.iter().any(|(i, _, _)| i == s)) =>
        {
            let mut a = vec!["fim", "start"];
            a.extend(sets.iter().copied());
            run_timed(exe, &a, 280, false)
        }
        ("cves_update_plan", []) => run_timed(exe, &["cves", "update", "plan"], 120, false),
        ("cves_update_apply", [hash]) => {
            let plan = run_timed(exe, &["cves", "update", "plan"], 120, false)?;
            if plan_hash(&plan.body) != *hash {
                return Err(
                    "The plan changed since you looked at it. Plan the updates again.".into(),
                );
            }
            run_timed(exe, &["cves", "update", "apply"], 1500, false)
        }
        ("cves_update_undo", []) => run_timed(exe, &["cves", "update", "undo"], 900, false),
        ("cves_update_history", []) => run_timed(exe, &["cves", "update", "history"], 20, false),
        ("cves_scan", []) => run_timed(exe, &["cves", "scan", "--json"], 280, false),
        ("sitecheck_list", []) => run_timed(exe, &["sitecheck", "list"], 20, false),
        ("sitecheck_run", [name])
            if name.len() <= 253
                && name.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-'
                }) =>
        {
            run_timed(exe, &["sitecheck", "run", name], 100, false)
        }
        ("leakscan_list", []) => run_timed(exe, &["leakscan", "list"], 20, false),
        ("leakscan_run", [dir, git, root, verify])
            if dir.len() <= 200
                && dir.starts_with('/')
                && dir
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
                && [git, root, verify].iter().all(|f| **f == "0" || **f == "1") =>
        {
            let mut a = vec!["leakscan", "run", dir];
            if *git == "1" {
                a.push("--git");
            }
            if *root == "1" {
                a.push("--as-root");
            }
            if *verify == "1" {
                a.push("--verify");
            }
            run_timed(exe, &a, 330, false)
        }
        ("private_status", []) => run_timed(exe, &["private", "status"], 20, false),
        ("private_plan", a) if crate::private::check_args(a) => {
            let mut v = vec!["private", "plan"];
            v.extend_from_slice(a);
            run_timed(exe, &v, 90, false)
        }
        ("private_apply", [hash, a @ ..]) if crate::private::check_args(a) => {
            let mut p = vec!["private", "plan"];
            p.extend_from_slice(a);
            let plan = run_timed(exe, &p, 90, false)?;
            if plan_hash(&plan.body) != *hash {
                return Err("The plan changed since you looked at it. Open the step again.".into());
            }
            let mut v = vec!["private", "apply"];
            v.extend_from_slice(a);
            run_timed(exe, &v, 240, true)
        }
        ("private_config", [name]) if crate::private::valid_name(name) => {
            run_timed(exe, &["private", "config", name], 30, false)
        }
        ("selfupdate_check", []) => run_timed(exe, &["selfupdate", "check"], 60, false),
        ("selfupdate_install", []) => run_timed(exe, &["selfupdate", "install"], 400, false),
        ("selfupdate_rollback", []) => run_timed(exe, &["selfupdate", "rollback"], 60, false),
        ("updatecheck_status", []) => run_timed(exe, &["updatecheck", "status"], 20, false),
        ("updatecheck_on", [u])
            if u.starts_with("https://")
                && u.len() <= 200
                && u.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/:._-?=&%~+".contains(&b)) =>
        {
            run_timed(exe, &["updatecheck", "on", u], 20, false)
        }
        ("updatecheck_off", []) => run_timed(exe, &["updatecheck", "off"], 20, false),
        ("updatecheck_now", []) => run_timed(exe, &["updatecheck", "now"], 60, false),
        ("areas", []) => run_timed(exe, &["areas"], 120, false),
        ("changes", []) => run_timed(exe, &["changes"], 200, false),
        ("drill", []) => run_timed(exe, &["drill"], 90, false),
        ("webfw_status", []) => run_timed(exe, &["webfw", "status"], 20, false),
        ("webfw_recent", []) => run_timed(exe, &["webfw", "recent"], 20, false),
        ("webfw_block", []) => run_timed(exe, &["webfw", "block"], 60, false),
        ("webfw_detect", []) => run_timed(exe, &["webfw", "detect"], 60, false),
        ("trapblock_status", []) => run_timed(exe, &["trapblock", "status"], 20, false),
        ("trapblock_on", []) => run_timed(exe, &["trapblock", "on"], 20, false),
        ("trapblock_off", []) => run_timed(exe, &["trapblock", "off"], 20, false),
        ("outbound_status", []) => run_timed(exe, &["outbound", "status"], 20, false),
        ("outbound_on", []) => run_timed(exe, &["outbound", "on"], 20, false),
        ("outbound_off", []) => run_timed(exe, &["outbound", "off"], 20, false),
        ("auditlog_status", []) => run_timed(exe, &["auditlog", "status"], 20, false),
        ("auditlog_on", []) => run_timed(exe, &["auditlog", "on"], 60, false),
        ("auditlog_off", []) => run_timed(exe, &["auditlog", "off"], 60, false),
        ("panic_status", []) => run_timed(exe, &["panic", "status"], 20, false),
        ("panic_evidence", []) => run_timed(exe, &["panic", "evidence"], 120, false),
        ("panic_undo", []) => run_timed(exe, &["panic", "undo"], 20, false),
        ("panic_lock", [ip]) if ip.parse::<std::net::IpAddr>().is_ok() => {
            // Evidence first: locking changes what the server shows, so save what it shows now.
            let _ = run_timed(exe, &["incident", "save"], 200, false);
            let a = run_timed(exe, &["panic", "lock", ip], 20, false)?;
            if a.exit == 0 {
                spawn_detached(exe, &["panic", "undo-in", "900"])?;
            }
            Ok(a)
        }
        ("https_list", []) => run_timed(exe, &["https", "list"], 20, false),
        ("https_remove", [d]) if crate::https::valid_domain(d) => {
            run_timed(exe, &["https", "remove", d], 40, false)
        }
        ("https_add", [d, p])
            if crate::https::valid_domain(d)
                && p.parse::<u16>().is_ok_and(crate::https::valid_port) =>
        {
            run_timed(exe, &["https", "add", d, p], 60, false)
        }
        ("keys_list", []) => run_timed(exe, &["keys", "list"], 20, false),
        ("keys_prune", []) => run_timed(exe, &["keys", "prune"], 20, false),
        ("keys_revoke", [id]) if id.len() == 8 && id.chars().all(|c| c.is_ascii_hexdigit()) => {
            run_timed(exe, &["keys", "revoke", id], 20, false)
        }
        ("keys_add", [user, hours, key])
            if !user.is_empty()
                && user.len() <= 32
                && user
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric())
                && user
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                && hours.len() <= 3
                && hours.chars().all(|c| c.is_ascii_digit())
                && key.len() <= 4000
                && !key.chars().any(char::is_control) =>
        {
            run_timed(exe, &["keys", "add", user, hours, key], 20, false)
        }
        ("secrets_count", []) => run_timed(exe, &["secrets", "count"], 20, false),
        ("secrets_restore", []) => run_timed(exe, &["secrets", "restore"], 60, false),
        ("fleet_dir", []) => run_timed(exe, &["fleet", "dir"], 60, false),
        ("rebuild_export", []) => run_timed(exe, &["rebuild", "export"], 30, false),
        ("perms_plan", []) => run_timed(exe, &["perms", "plan"], 30, false),
        ("perms_count", []) => run_timed(exe, &["perms", "count"], 20, false),
        ("perms_apply", [hash])
            if !hash.is_empty() && hash.chars().all(|c| c.is_ascii_hexdigit()) =>
        {
            run_timed(exe, &["perms", "apply", hash], 30, false)
        }
        ("perms_restore", []) => run_timed(exe, &["perms", "restore"], 30, false),
        ("backup_status", []) => run_timed(exe, &["backup", "status"], 20, false),
        ("backup_setup", [repo, sources @ ..])
            if !sources.is_empty()
                && sources.len() <= 10
                && std::iter::once(repo).chain(sources.iter()).all(|p| {
                    p.starts_with('/')
                        && p.len() <= 200
                        && p.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b))
                }) =>
        {
            let mut a = vec!["backup", "setup", *repo];
            a.extend(sources.iter().copied());
            run_timed(exe, &a, 180, false)
        }
        ("backup_run", []) => run_timed(exe, &["backup", "run"], 3700, false),
        ("backup_test", []) => run_timed(exe, &["backup", "test"], 2500, false),
        ("backup_schedule_on", []) => run_timed(exe, &["backup", "schedule", "on"], 60, false),
        ("backup_schedule_off", []) => run_timed(exe, &["backup", "schedule", "off"], 60, false),
        ("webshell_list", []) => run_timed(exe, &["webshell", "list"], 25, false),
        ("webshell_quarantine", [path]) if path.starts_with('/') => {
            run_timed(exe, &["webshell", "quarantine", path], 25, false)
        }
        ("webshell_restore", [name])
            if !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_') =>
        {
            run_timed(exe, &["webshell", "restore", name], 25, false)
        }
        ("alert_test", []) => run_timed(exe, &["alerts", "--test"], 30, false),
        ("watch_status", []) => Ok(Answer {
            exit: 0,
            body: std::fs::read_to_string(crate::watch::HEARTBEAT_FILE).unwrap_or_default(),
        }),
        // Is the engine free? While an apply waits for confirm it holds the lock,
        // so a history call that does not finish in 3 seconds means "still waiting".
        ("probe", []) => run_timed(exe, &["history"], 3, false).map(|a| Answer {
            exit: a.exit,
            body: String::new(),
        }),
        _ => Err("refused: unknown operation".into()),
    }
}

/// Starts serving on `path`; the socket belongs to `owner_uid` and nobody else.
pub fn serve(exe: PathBuf, path: &Path, token: String, owner_uid: u32) -> std::io::Result<()> {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    std::os::unix::fs::chown(path, Some(owner_uid), None)?;
    let exe = std::sync::Arc::new(exe);
    let token = std::sync::Arc::new(token);
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let (exe, token) = (std::sync::Arc::clone(&exe), std::sync::Arc::clone(&token));
        // One thread per request, so a scan that takes minutes does not stop the pages from loading.
        std::thread::spawn(move || {
            let mut line = String::new();
            if BufReader::new(&stream)
                .take(2048)
                .read_line(&mut line)
                .is_err()
            {
                return;
            }
            let parts: Vec<&str> = line.trim_end_matches('\n').split('\t').collect();
            let reply = match parts.as_slice() {
                [t, op, rest @ ..] if constant_eq(t, &token) => {
                    // Looking never waits for changing; changes and the same slow scan run one at a time.
                    let _guard = if read_only(op) {
                        lock_for(op)
                    } else {
                        CHANGES
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                    };
                    execute(&exe, op, rest)
                }
                _ => Err("refused: bad token".into()),
            };
            match reply {
                Ok(a) => {
                    let _ = writeln!(stream, "OK {}", a.exit);
                    let _ = stream.write_all(a.body.as_bytes());
                }
                Err(e) => {
                    let _ = writeln!(stream, "ERR {}", e.replace('\n', " "));
                }
            }
        });
    }
    Ok(())
}

/// Held while a changing operation runs, so two of them never overlap.
static CHANGES: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// One lock per read-only operation name: the same scan does not run twice at once, different ones do.
/// The set of names is the fixed list of operations, so the few leaked locks are bounded.
static SLOW: std::sync::Mutex<Vec<(String, &'static std::sync::Mutex<()>)>> =
    std::sync::Mutex::new(Vec::new());

fn lock_for(op: &str) -> std::sync::MutexGuard<'static, ()> {
    let m: &'static std::sync::Mutex<()> = {
        let mut v = SLOW
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, m)) = v.iter().find(|(n, _)| n == op) {
            m
        } else {
            let m: &'static std::sync::Mutex<()> = Box::leak(Box::new(std::sync::Mutex::new(())));
            v.push((op.to_owned(), m));
            m
        }
    };
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Operations that only look (or only record what they found) and so may run while something else runs.
fn read_only(op: &str) -> bool {
    matches!(
        op,
        "check"
            | "history"
            | "plan"
            | "settings"
            | "areas"
            | "changes"
            | "fleet_dir"
            | "cves_scan"
            | "containers_check"
            | "containers_scan"
            | "domain_check"
            | "fim_check"
            | "anomaly_scan"
            | "compliance_run"
            | "sitecheck_run"
            | "leakscan_run"
            | "digest_preview"
            | "incident_report"
    ) || ["_last", "_status", "_list", "_history", "_count", "_plan"]
        .iter()
        .any(|x| op.ends_with(x))
}

fn constant_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0_u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_looking_operations_run_beside_others() {
        for op in [
            "cves_scan",
            "containers_scan",
            "domain_check",
            "fim_check",
            "cves_last",
            "fim_status",
            "incident_list",
            "plan",
        ] {
            assert!(read_only(op), "{op}");
        }
        for op in [
            "apply",
            "undo",
            "cves_update_apply",
            "cves_update_undo",
            "fim_accept",
            "fim_start",
            "settings_set",
            "panic_lock",
            "selfupdate_install",
            "backup_run",
            "incident_save",
            "digest_send",
            "private_apply",
        ] {
            assert!(!read_only(op), "{op}");
        }
    }

    #[test]
    fn a_slow_scan_does_not_hold_up_another_operation() {
        let a = lock_for("slow_a");
        let t = std::thread::spawn(|| {
            let _b = lock_for("slow_b");
            let _c = CHANGES
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        });
        t.join().unwrap();
        drop(a);
    }

    #[test]
    fn helper_refuses_unknown_ids() {
        let exe = Path::new("/bin/true");
        assert!(execute(exe, "plan", &["rm -rf /"]).is_err());
        assert!(execute(exe, "apply", &["ssh.server;id", "x"]).is_err());
        assert!(execute(exe, "shell", &["ls"]).is_err());
        assert!(execute(exe, "confirm", &[]).is_err());
        assert!(execute(exe, "check", &["--evil"]).is_err());
    }

    #[test]
    fn apply_refuses_changed_plan() {
        let exe = Path::new("/bin/true");
        let err = execute(exe, "apply", &["kernel.sysctl", "0000"]).unwrap_err();
        assert!(err.contains("plan changed"));
    }

    #[test]
    fn lockout_modules_get_a_timer() {
        assert_eq!(deadman_for("ssh.server"), "5m");
        assert_eq!(deadman_for("firewall.inbound"), "5m");
        assert_eq!(deadman_for("kernel.sysctl"), "off");
    }

    fn script(name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = std::env::temp_dir().join(format!("guard-test-{}-{name}.sh", std::process::id()));
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn apply_waiting_for_confirm_returns_quickly_with_exit_4() {
        let exe = script(
            "pending",
            "echo 'Changes are live. Run guard confirm'; sleep 3",
        );
        let started = Instant::now();
        let a = run_timed(&exe, &[], 30, true).unwrap();
        assert_eq!(a.exit, 4);
        assert!(a.body.contains("Changes are live"));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "must not wait for the child"
        );
        let _ = std::fs::remove_file(exe);
    }

    #[test]
    fn finished_run_returns_its_own_exit_and_a_hung_one_is_stopped() {
        let ok = script("ok", "echo done; exit 0");
        let a = run_timed(&ok, &[], 30, true).unwrap();
        assert_eq!((a.exit, a.body.trim()), (0, "done"));
        let hung = script("hung", "sleep 20");
        let err = run_timed(&hung, &[], 1, false).unwrap_err();
        assert!(err.contains("too long"));
        let _ = std::fs::remove_file(ok);
        let _ = std::fs::remove_file(hung);
    }
}

//! Web shell watch: a web server that starts a shell, and script files that appear or change in
//! web folders. Built into Guard (no download). Everything read from the server is untrusted text.
//!
//! Limits, stated plainly: the process scan looks every couple of seconds, so a command that
//! lives for less than that can be missed (the file scan still sees the dropped script). Some
//! applications run shell commands on purpose; each alert shows the command so you can judge.
//! This module does not read file contents or match known web-shell code; it watches where
//! scripts appear and what the web server starts.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::sanitize;

/// Folders that usually hold websites.
pub const WEB_ROOTS: &[&str] = &["/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html"];
/// What the watcher found, newest last (tab separated).
pub const FINDINGS: &str = "/var/lib/guard/webshell-findings";
/// Script files seen at the last look (tab separated).
pub const FILES_STATE: &str = "/var/lib/guard/webshell-files";
/// Where quarantined files wait.
pub const QUARANTINE_DIR: &str = "/var/lib/guard/quarantine";

const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ash", "ksh", "csh", "tcsh"];
const WEB_PROCS: &[&str] = &[
    "nginx",
    "apache2",
    "httpd",
    "php-fpm",
    "php-cgi",
    "lighttpd",
    "caddy",
    "gunicorn",
    "uwsgi",
    "frankenphp",
];
const WEB_USERS: &[&str] = &[
    "www-data", "www", "nginx", "apache", "http", "httpd", "caddy",
];
const SCRIPT_EXT: &[&str] = &[
    "php", "phtml", "phar", "php3", "php4", "php5", "php7", "php8", "jsp", "jspx", "asp", "aspx",
    "cgi", "pl",
];
const UPLOAD_DIRS: &[&str] = &[
    "upload", "uploads", "files", "media", "images", "img", "cache", "tmp", "temp", "assets",
    "static",
];
const SKIP_DIRS: &[&str] = &["node_modules", ".git"];
const MAX_FILES: usize = 50_000;
const MAX_DEPTH: usize = 12;
const PLAIN_CHANGE_LIMIT: usize = 20;
const KEEP_FINDINGS: usize = 100;

/// One running process, as read from `/proc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proc {
    /// Process id.
    pub pid: u32,
    /// Parent process id.
    pub ppid: u32,
    /// Short name.
    pub comm: String,
    /// Owner.
    pub uid: u32,
    /// Controlling terminal number (0 = none).
    pub tty: u64,
    /// Start time in clock ticks since boot; with the pid it identifies one process.
    pub start: u64,
    /// Command line, cleaned and shortened.
    pub cmd: String,
}

/// One thing worth telling the owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// `process` or `file`.
    pub kind: String,
    /// The file path, or the command.
    pub target: String,
    /// Why it matters.
    pub reason: String,
    /// True when it looks like an attack rather than a change.
    pub urgent: bool,
}

/// Reads `/proc/<pid>/stat`: parent, name, terminal, start time.
#[must_use]
pub fn parse_stat(text: &str) -> Option<(u32, String, u64, u64)> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let comm = text.get(open + 1..close)?.to_owned();
    let rest: Vec<&str> = text.get(close + 1..)?.split_whitespace().collect();
    Some((
        rest.get(1)?.parse().ok()?,
        comm,
        rest.get(4)?.parse().ok()?,
        rest.get(19)?.parse().ok()?,
    ))
}

/// First number on the `Uid:` line of `/proc/<pid>/status`.
#[must_use]
pub fn parse_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// Reads every process under `root` (normally `/proc`). Unreadable ones are skipped.
#[must_use]
pub fn read_procs(root: &Path) -> Vec<Proc> {
    let Ok(rd) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        let dir = e.path();
        let Some((ppid, comm, tty, start)) = std::fs::read_to_string(dir.join("stat"))
            .ok()
            .and_then(|t| parse_stat(&t))
        else {
            continue;
        };
        let uid = std::fs::read_to_string(dir.join("status"))
            .ok()
            .and_then(|t| parse_uid(&t))
            .unwrap_or(u32::MAX);
        let mut raw = Vec::new();
        if let Ok(f) = std::fs::File::open(dir.join("cmdline")) {
            let _ = f.take(2048).read_to_end(&mut raw);
        }
        let cmd: String = sanitize::clean(&String::from_utf8_lossy(&raw).replace('\0', " "))
            .trim()
            .chars()
            .take(200)
            .collect();
        out.push(Proc {
            pid,
            ppid,
            comm: sanitize::clean(&comm),
            uid,
            tty,
            start,
            cmd,
        });
    }
    out
}

/// Ids of the users web servers usually run as, from `/etc/passwd` text.
#[must_use]
pub fn web_user_uids(passwd: &str) -> BTreeSet<u32> {
    passwd
        .lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            let uid = f.nth(1)?.parse().ok()?;
            WEB_USERS.contains(&name).then_some(uid)
        })
        .collect()
}

fn is_web(comm: &str) -> bool {
    WEB_PROCS.iter().any(|w| comm.starts_with(w))
}

/// `sh -c /usr/sbin/sendmail ...` is how PHP sends mail; plain, with no shell tricks.
fn is_plain_sendmail(cmd: &str) -> bool {
    let Some((_, rest)) = cmd.split_once(" -c ") else {
        return false;
    };
    let rest = rest.trim();
    let first = rest.split_whitespace().next().unwrap_or("");
    (first.ends_with("/sendmail") || first == "sendmail")
        && !rest.chars().any(|c| ";|&`$()<>\\'\"".contains(c))
}

/// Shells that a web server started, or that run as the web user with no terminal.
#[must_use]
pub fn suspicious_shells(procs: &[Proc], web_uids: &BTreeSet<u32>) -> Vec<(Proc, String)> {
    let by_pid: BTreeMap<u32, &Proc> = procs.iter().map(|p| (p.pid, p)).collect();
    let mut out = Vec::new();
    for p in procs {
        if !SHELLS.contains(&p.comm.as_str()) || is_plain_sendmail(&p.cmd) {
            continue;
        }
        let mut cur = p.ppid;
        let mut parent = None;
        for _ in 0..4 {
            let Some(a) = by_pid.get(&cur) else { break };
            if is_web(&a.comm) {
                parent = Some(a.comm.clone());
                break;
            }
            cur = a.ppid;
        }
        let reason = match parent {
            Some(w) => format!("a shell was started by the web server ({w})"),
            None if web_uids.contains(&p.uid) && p.tty == 0 => format!(
                "a shell is running as the web user (id {}) with no terminal",
                p.uid
            ),
            None => continue,
        };
        out.push((p.clone(), reason));
    }
    out
}

/// Looks at the running processes now.
#[must_use]
pub fn scan_processes(root: &Path, passwd: &str) -> Vec<(Proc, String)> {
    suspicious_shells(&read_procs(root), &web_user_uids(passwd))
}

/// A script file's change time and size.
pub type Sig = (u64, u64);

fn is_script(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| SCRIPT_EXT.contains(&e.to_ascii_lowercase().as_str()))
}

fn in_upload_dir(path: &str, root: &str) -> bool {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let mut parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    parts.pop();
    parts
        .iter()
        .any(|d| UPLOAD_DIRS.contains(&d.to_ascii_lowercase().as_str()))
}

/// All script files under the roots. Symlinks are not followed. Stops at a size limit.
#[must_use]
pub fn scan_files(roots: &[PathBuf]) -> (BTreeMap<String, Sig>, bool) {
    let mut out = BTreeMap::new();
    let mut stack: Vec<(PathBuf, usize)> = roots.iter().map(|r| (r.clone(), 0)).collect();
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let Ok(md) = e.metadata() else { continue };
            let name = e.file_name().to_string_lossy().into_owned();
            let ft = md.file_type();
            if ft.is_dir() && depth < MAX_DEPTH && !SKIP_DIRS.contains(&name.as_str()) {
                stack.push((e.path(), depth + 1));
            } else if ft.is_file() && is_script(&name) {
                if out.len() >= MAX_FILES {
                    return (out, true);
                }
                out.insert(
                    e.path().to_string_lossy().into_owned(),
                    (md.mtime().unsigned_abs(), md.len()),
                );
            }
        }
    }
    (out, false)
}

fn root_of<'a>(path: &str, roots: &'a [&'a str]) -> &'a str {
    roots
        .iter()
        .find(|r| path.starts_with(**r))
        .copied()
        .unwrap_or("")
}

/// What changed in the web folders since the last look. The first look (`prev` is `None`) is only
/// a baseline and reports nothing, so old code does not flood the phone.
#[must_use]
pub fn check_files(
    prev: Option<&BTreeMap<String, Sig>>,
    now: &BTreeMap<String, Sig>,
    roots: &[&str],
) -> Vec<Finding> {
    let Some(prev) = prev else { return Vec::new() };
    let mut out = Vec::new();
    let mut plain: Vec<(&str, &str)> = Vec::new();
    for (path, sig) in now {
        let what = match prev.get(path) {
            None => "a new script file appeared",
            Some(old) if old != sig => "a script file changed",
            Some(_) => continue,
        };
        if in_upload_dir(path, root_of(path, roots)) {
            out.push(Finding {
                kind: "file".into(),
                target: sanitize::clean(path),
                reason: format!("{what} in an upload or cache folder, where scripts should not be"),
                urgent: true,
            });
        } else {
            plain.push((path, what));
        }
    }
    if plain.len() > PLAIN_CHANGE_LIMIT {
        let sample: Vec<String> = plain
            .iter()
            .take(3)
            .map(|(p, _)| sanitize::clean(p))
            .collect();
        out.push(Finding {
            kind: "file".into(),
            target: format!("{} script files", plain.len()),
            reason: format!(
                "many script files changed at once (a deploy or an attack), for example {}",
                sample.join(", ")
            ),
            urgent: false,
        });
    } else {
        for (p, what) in plain {
            out.push(Finding {
                kind: "file".into(),
                target: sanitize::clean(p),
                reason: what.to_owned(),
                urgent: false,
            });
        }
    }
    out
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn unesc(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some(o) => out.push(o),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// File text for the remembered scripts.
#[must_use]
pub fn render_files(m: &BTreeMap<String, Sig>) -> String {
    m.iter()
        .map(|(p, (t, s))| format!("{t}\t{s}\t{}\n", esc(p)))
        .collect()
}

/// Reads the remembered scripts back.
#[must_use]
pub fn parse_files(text: &str) -> BTreeMap<String, Sig> {
    text.lines()
        .filter_map(|l| {
            let mut g = l.splitn(3, '\t');
            let t = g.next()?.parse().ok()?;
            let s = g.next()?.parse().ok()?;
            Some((unesc(g.next()?), (t, s)))
        })
        .collect()
}

fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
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

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Adds findings to the findings file (newest last, at most 100 kept).
pub fn record(findings: &[Finding], file: &Path) {
    if findings.is_empty() {
        return;
    }
    let mut lines: Vec<String> = std::fs::read_to_string(file)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect();
    let t = now_secs();
    for f in findings {
        lines.push(format!(
            "{t}\t{}\t{}\t{}\t{}",
            f.kind,
            u8::from(f.urgent),
            esc(&f.target),
            esc(&f.reason)
        ));
    }
    let keep = lines.len().saturating_sub(KEEP_FINDINGS);
    let text: String = lines[keep..].iter().map(|l| format!("{l}\n")).collect();
    let _ = write_private(file, &text);
}

/// Web folders that exist on this server.
#[must_use]
pub fn existing_roots() -> Vec<PathBuf> {
    WEB_ROOTS
        .iter()
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .collect()
}

/// One file look: compare with the last one, remember the new state, return what is worth saying.
pub fn files_look(state_file: &Path, roots: &[PathBuf]) -> Vec<Finding> {
    if roots.is_empty() {
        return Vec::new();
    }
    let prev = std::fs::read_to_string(state_file)
        .ok()
        .map(|t| parse_files(&t));
    let (now, _truncated) = scan_files(roots);
    let root_strs: Vec<String> = roots
        .iter()
        .map(|r| r.to_string_lossy().into_owned())
        .collect();
    let refs: Vec<&str> = root_strs.iter().map(String::as_str).collect();
    let found = check_files(prev.as_ref(), &now, &refs);
    if prev.as_ref() != Some(&now) {
        let _ = write_private(state_file, &render_files(&now));
    }
    found
}

/// One entry of the quarantine index.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Quarantined {
    name: String,
    original: String,
    mode: u32,
    uid: u32,
    gid: u32,
    time: u64,
}

fn read_index(qdir: &Path) -> Vec<Quarantined> {
    std::fs::read_to_string(qdir.join("index"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            Some(Quarantined {
                name: (*f.first()?).to_owned(),
                original: unesc(f.get(1)?),
                mode: f.get(2)?.parse().ok()?,
                uid: f.get(3)?.parse().ok()?,
                gid: f.get(4)?.parse().ok()?,
                time: f.get(5)?.parse().ok()?,
            })
        })
        .collect()
}

fn write_index(qdir: &Path, list: &[Quarantined]) -> std::io::Result<()> {
    let text: String = list
        .iter()
        .map(|q| {
            format!(
                "{}\t{}\t{}\t{}\t{}\t{}\n",
                q.name,
                esc(&q.original),
                q.mode,
                q.uid,
                q.gid,
                q.time
            )
        })
        .collect();
    write_private(&qdir.join("index"), &text)
}

fn under_roots(path: &Path, roots: &[PathBuf]) -> bool {
    let Some(Ok(parent)) = path.parent().map(Path::canonicalize) else {
        return false;
    };
    roots
        .iter()
        .filter_map(|r| r.canonicalize().ok())
        .any(|r| parent.starts_with(&r))
}

/// Moves a script out of a web folder into quarantine (mode 000, root only). Can be undone.
pub fn quarantine(path: &str, roots: &[PathBuf], qdir: &Path, now: u64) -> Result<String, String> {
    if !path.starts_with('/') || path.contains("..") || path.contains('\t') || path.contains('\n') {
        return Err("That path is not allowed.".into());
    }
    let p = Path::new(path);
    let md =
        std::fs::symlink_metadata(p).map_err(|_| "That file is not there any more.".to_owned())?;
    if !md.file_type().is_file() {
        return Err("Only regular files can be quarantined.".into());
    }
    if !under_roots(p, roots) {
        return Err("That file is not inside a web folder.".into());
    }
    std::fs::create_dir_all(qdir).map_err(|e| e.to_string())?;
    std::fs::set_permissions(qdir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    let base: String = p
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut name = format!("{now}-{base}");
    let mut n = 1;
    while qdir.join(&name).exists() {
        name = format!("{now}-{n}-{base}");
        n += 1;
    }
    let dest = qdir.join(&name);
    if std::fs::rename(p, &dest).is_err() {
        std::fs::copy(p, &dest).map_err(|e| e.to_string())?;
        std::fs::remove_file(p).map_err(|e| e.to_string())?;
    }
    std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o000))
        .map_err(|e| e.to_string())?;
    let mut list = read_index(qdir);
    list.push(Quarantined {
        name: name.clone(),
        original: path.to_owned(),
        time: now,
        mode: md.mode() & 0o7777,
        uid: md.uid(),
        gid: md.gid(),
    });
    write_index(qdir, &list).map_err(|e| e.to_string())?;
    Ok(name)
}

/// Puts a quarantined file back where it was, as it was.
pub fn restore(name: &str, roots: &[PathBuf], qdir: &Path) -> Result<String, String> {
    let mut list = read_index(qdir);
    let i = list
        .iter()
        .position(|q| q.name == name)
        .ok_or("That file is not in quarantine.")?;
    let q = list[i].clone();
    let orig = Path::new(&q.original);
    if orig.exists() {
        return Err("A file already exists at the original place. Nothing was changed.".into());
    }
    if !under_roots(orig, roots) {
        return Err(
            "The original folder is gone or is not a web folder. Nothing was changed.".into(),
        );
    }
    let src = qdir.join(&q.name);
    std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    if std::fs::rename(&src, orig).is_err() {
        std::fs::copy(&src, orig).map_err(|e| e.to_string())?;
        std::fs::remove_file(&src).map_err(|e| e.to_string())?;
    }
    let _ = std::os::unix::fs::chown(orig, Some(q.uid), Some(q.gid));
    std::fs::set_permissions(orig, std::fs::Permissions::from_mode(q.mode))
        .map_err(|e| e.to_string())?;
    list.remove(i);
    write_index(qdir, &list).map_err(|e| e.to_string())?;
    Ok(q.original)
}

/// A finding as the Monitor page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Shown {
    /// Unix seconds.
    pub time: u64,
    /// `process` or `file`.
    pub kind: String,
    /// Looks like an attack.
    pub urgent: bool,
    /// Path or command.
    pub target: String,
    /// Why.
    pub reason: String,
}

/// A quarantined file as the Monitor page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct ShownQ {
    /// Name in quarantine (used to restore).
    pub name: String,
    /// Original path.
    pub original: String,
    /// Unix seconds.
    pub time: u64,
}

/// What the Monitor page shows.
#[derive(Debug, Clone, Default, Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Overview {
    /// Web folders being watched.
    pub roots: Vec<String>,
    /// Recent findings, newest first.
    pub findings: Vec<Shown>,
    /// Files in quarantine.
    pub quarantined: Vec<ShownQ>,
}

/// Builds the overview from the files on disk.
#[must_use]
pub fn overview(findings_file: &Path, qdir: &Path, roots: &[PathBuf]) -> Overview {
    let mut findings: Vec<Shown> = std::fs::read_to_string(findings_file)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.splitn(5, '\t').collect();
            Some(Shown {
                time: f.first()?.parse().ok()?,
                kind: sanitize::clean(f.get(1)?),
                urgent: *f.get(2)? == "1",
                target: sanitize::clean(&unesc(f.get(3)?)),
                reason: sanitize::clean(&unesc(f.get(4)?)),
            })
        })
        .collect();
    findings.reverse();
    Overview {
        roots: roots
            .iter()
            .map(|r| r.to_string_lossy().into_owned())
            .collect(),
        findings,
        quarantined: read_index(qdir)
            .into_iter()
            .map(|q| ShownQ {
                name: q.name,
                original: sanitize::clean(&q.original),
                time: q.time,
            })
            .collect(),
    }
}

/// `guard webshell list|quarantine <path>|restore <name>`. Needs root.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let roots = existing_roots();
    let q = Path::new(QUARANTINE_DIR);
    let say = |r: Result<String, String>, ok: &str| match r {
        Ok(v) => {
            println!("{ok} {v}");
            0
        }
        Err(e) => {
            println!("{e}");
            1
        }
    };
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["list"] => {
            println!(
                "{}",
                serde_json::to_string(&overview(Path::new(FINDINGS), q, &roots))?
            );
            Ok(0)
        }
        ["quarantine", path] => Ok(say(
            quarantine(path, &roots, q, now_secs()),
            "Moved to quarantine as",
        )),
        ["restore", name] => Ok(say(restore(name, &roots, q), "Put back")),
        _ => anyhow::bail!("usage: guard webshell list | quarantine <path> | restore <name>"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: u32, ppid: u32, comm: &str, uid: u32, tty: u64, cmd: &str) -> Proc {
        Proc {
            pid,
            ppid,
            comm: comm.into(),
            uid,
            tty,
            start: 1,
            cmd: cmd.into(),
        }
    }

    #[test]
    fn parses_proc_files() {
        let (ppid, comm, tty, start) = parse_stat("123 (php-fpm: pool (x)) S 77 1 1 0 -1 4194560 100 0 0 0 1 1 0 0 20 0 1 0 987654 1000 100 18446744073709551615").unwrap();
        assert_eq!(
            (ppid, comm.as_str(), tty, start),
            (77, "php-fpm: pool (x)", 0, 987_654)
        );
        assert_eq!(parse_uid("Name:\tx\nUid:\t33\t33\t33\t33\n"), Some(33));
        assert_eq!(
            web_user_uids(
                "root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\nbob:x:1000:1000::/home/bob:/bin/bash\n"
            ),
            BTreeSet::from([33])
        );
    }

    #[test]
    fn shell_started_by_web_server_is_caught_even_through_a_middle_process() {
        let web = BTreeSet::from([33]);
        let procs = vec![
            proc(1, 0, "systemd", 0, 0, ""),
            proc(10, 1, "nginx", 0, 0, "nginx: master"),
            proc(11, 10, "php-fpm8.3", 33, 0, "php-fpm: pool www"),
            proc(12, 11, "sh", 33, 0, "sh -c id"),
            proc(13, 12, "bash", 33, 0, "bash -i"),
            proc(20, 1, "bash", 1000, 34816, "-bash"),
        ];
        let hits = suspicious_shells(&procs, &web);
        let pids: Vec<u32> = hits.iter().map(|(p, _)| p.pid).collect();
        assert_eq!(
            pids,
            vec![12, 13],
            "the owner's own terminal shell is left alone"
        );
        assert!(hits[0].1.contains("php-fpm"));
    }

    #[test]
    fn orphaned_web_user_shell_without_terminal_is_caught_but_mail_is_not() {
        let web = BTreeSet::from([33]);
        let procs = vec![
            proc(30, 1, "bash", 33, 0, "bash -c something odd"),
            proc(31, 1, "sh", 33, 0, "sh -c /usr/sbin/sendmail -t -i"),
            proc(
                32,
                1,
                "sh",
                33,
                0,
                "sh -c /usr/sbin/sendmail -t -i; other-command",
            ),
            proc(33, 1, "bash", 0, 0, "bash /root/cron.sh"),
        ];
        let pids: Vec<u32> = suspicious_shells(&procs, &web)
            .iter()
            .map(|(p, _)| p.pid)
            .collect();
        assert_eq!(pids, vec![30, 32]);
    }

    #[test]
    fn reads_a_fake_proc_tree() {
        let root = std::env::temp_dir().join(format!("guard-proc-{}", std::process::id()));
        let d = root.join("42");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("stat"),
            "42 (sh) S 11 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 555 0 0",
        )
        .unwrap();
        std::fs::write(d.join("status"), "Uid:\t33\t33\t33\t33\n").unwrap();
        std::fs::write(d.join("cmdline"), b"sh\0-c\0id\x1b[31m\0").unwrap();
        std::fs::create_dir_all(root.join("self")).unwrap();
        let p = read_procs(&root);
        assert_eq!(p.len(), 1);
        assert_eq!(
            (p[0].pid, p[0].ppid, p[0].uid, p[0].start),
            (42, 11, 33, 555)
        );
        assert!(!p[0].cmd.contains('\u{1b}'));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn file_changes_after_a_baseline() {
        let roots = ["/var/www"];
        let mut base = BTreeMap::new();
        base.insert("/var/www/site/index.php".to_owned(), (1, 10));
        assert!(
            check_files(None, &base, &roots).is_empty(),
            "first look is only a baseline"
        );
        let mut now = base.clone();
        now.insert("/var/www/site/uploads/2026/a.php".to_owned(), (5, 20));
        now.insert("/var/www/site/index.php".to_owned(), (2, 11));
        let f = check_files(Some(&base), &now, &roots);
        assert_eq!(f.len(), 2);
        assert!(
            f.iter()
                .any(|x| x.target.ends_with("a.php") && x.urgent && x.reason.contains("upload"))
        );
        assert!(
            f.iter().any(|x| x.target.ends_with("index.php")
                && !x.urgent
                && x.reason.contains("changed"))
        );
        assert!(check_files(Some(&now), &now, &roots).is_empty());
    }

    #[test]
    fn a_deploy_is_one_summary() {
        let roots = ["/var/www"];
        let base: BTreeMap<String, Sig> = BTreeMap::new();
        let mut now = BTreeMap::new();
        for i in 0..30 {
            now.insert(format!("/var/www/app/f{i}.php"), (9, 9));
        }
        let f = check_files(Some(&base), &now, &roots);
        assert_eq!(f.len(), 1);
        assert!(f[0].reason.contains("many script files"));
    }

    #[test]
    fn state_file_round_trips_odd_names() {
        let mut m = BTreeMap::new();
        m.insert("/var/www/a\tb\nc.php".to_owned(), (3, 4));
        m.insert("/var/www/x.php".to_owned(), (1, 2));
        assert_eq!(parse_files(&render_files(&m)), m);
    }

    #[test]
    fn scans_a_real_folder_and_quarantine_round_trips() {
        let base = std::env::temp_dir().join(format!("guard-web-{}", std::process::id()));
        let root = base.join("www");
        std::fs::create_dir_all(root.join("uploads")).unwrap();
        std::fs::create_dir_all(root.join("node_modules")).unwrap();
        std::fs::write(root.join("index.php"), "<?php echo 1;").unwrap();
        std::fs::write(root.join("uploads/x.php"), "one").unwrap();
        std::fs::write(root.join("node_modules/y.php"), "<?php").unwrap();
        std::fs::write(root.join("readme.txt"), "x").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", root.join("link.php")).unwrap();
        let (files, _) = scan_files(std::slice::from_ref(&root));
        let names: Vec<String> = files
            .keys()
            .map(|p| p.rsplit('/').next().unwrap().to_owned())
            .collect();
        assert_eq!(
            names,
            vec!["index.php", "x.php"],
            "txt, node_modules and symlinks are skipped"
        );
        let state = base.join("state");
        let r = vec![root.clone()];
        assert!(
            files_look(&state, &r).is_empty(),
            "baseline reports nothing"
        );
        std::fs::write(root.join("uploads/new.php"), "<?php echo 2;").unwrap();
        let f = files_look(&state, &r);
        assert!(
            f.iter()
                .any(|x| x.target.ends_with("uploads/new.php") && x.urgent),
            "{f:?}"
        );
        let q = base.join("q");
        let target = root.join("uploads/x.php").to_string_lossy().into_owned();
        assert!(
            quarantine("/etc/passwd", &r, &q, 1).is_err(),
            "outside web folders"
        );
        assert!(
            quarantine(&root.join("link.php").to_string_lossy(), &r, &q, 1).is_err(),
            "symlink refused"
        );
        assert!(quarantine("/var/www/../etc/passwd", &r, &q, 1).is_err());
        let name = quarantine(&target, &r, &q, 100).unwrap();
        assert!(!Path::new(&target).exists());
        assert_eq!(
            std::fs::metadata(q.join(&name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0
        );
        assert_eq!(overview(&base.join("none"), &q, &r).quarantined.len(), 1);
        assert_eq!(restore(&name, &r, &q).unwrap(), target);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "one");
        assert!(restore(&name, &r, &q).is_err(), "gone from the index");
        std::fs::write(&target, "other").unwrap();
        let name2 = quarantine(&target, &r, &q, 101).unwrap();
        std::fs::write(&target, "new file").unwrap();
        assert!(
            restore(&name2, &r, &q)
                .unwrap_err()
                .contains("already exists")
        );
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn findings_are_kept_newest_first_and_capped() {
        let f = std::env::temp_dir().join(format!("guard-find-{}", std::process::id()));
        let _ = std::fs::remove_file(&f);
        for i in 0..120 {
            record(
                &[Finding {
                    kind: "file".into(),
                    target: format!("/var/www/{i}.php"),
                    reason: "r\tx".into(),
                    urgent: i % 2 == 0,
                }],
                &f,
            );
        }
        let ov = overview(&f, Path::new("/nonexistent"), &[]);
        assert_eq!(ov.findings.len(), 100);
        assert_eq!(ov.findings[0].target, "/var/www/119.php");
        assert_eq!(ov.findings[0].reason, "r\tx");
        let _ = std::fs::remove_file(f);
    }
}

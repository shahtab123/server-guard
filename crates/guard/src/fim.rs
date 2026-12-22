//! File integrity watch: remembers a fingerprint of the files that matter (system settings, SSH,
//! systemd units, web folders) and tells you what changed since: new, removed or changed files,
//! permissions and owners, with a before and after view for text files.
//!
//! Guard keeps its own record in `/var/lib/guard/fim` (root only). Copies of small text files are
//! kept to show the "before" side of a change; files that probably hold secrets are fingerprinted
//! but never copied. Guard changes none of the watched files. "Accept" only updates its own record.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::sanitize;

/// Guard's own record.
pub const DIR: &str = "/var/lib/guard/fim";
const MAX_FILES: usize = 60_000;
const MAX_HASH: u64 = 64 * 1024 * 1024;
const MAX_COPY: u64 = 64 * 1024;
const MAX_DIFF_LINES: usize = 1500;

/// The sets of places that can be watched: id, label, paths.
pub const SETS: &[(&str, &str, &[&str])] = &[
    ("system", "System settings (/etc)", &["/etc"]),
    (
        "ssh",
        "SSH access (server settings and every authorized_keys file)",
        &["/etc/ssh", "/root/.ssh", "/home/*/.ssh"],
    ),
    (
        "systemd",
        "Services (systemd units)",
        &[
            "/etc/systemd/system",
            "/usr/lib/systemd/system",
            "/lib/systemd/system",
        ],
    ),
    (
        "web",
        "Web folders (/var/www and similar)",
        &["/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html"],
    ),
];

const NOISY: &[&str] = &[
    "/etc/mtab",
    "/etc/resolv.conf",
    "/etc/adjtime",
    "/etc/ld.so.cache",
    "/etc/.pwd.lock",
    "/etc/passwd-",
    "/etc/group-",
    "/etc/shadow-",
    "/etc/gshadow-",
    "/etc/subuid-",
    "/etc/subgid-",
];

/// What Guard remembers about one path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    /// `file`, `dir` or `link`.
    pub kind: String,
    /// SHA-256 of the content (files), or the link target (links).
    pub sha: String,
    /// Permission bits, like 644.
    pub mode: u32,
    /// Owner id.
    pub uid: u32,
    /// Group id.
    pub gid: u32,
    /// Size in bytes.
    pub size: u64,
}

/// The remembered state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Baseline {
    /// The sets that are watched.
    pub sets: Vec<String>,
    /// Unix time it was taken.
    pub time: u64,
    /// Path to what it was.
    pub files: BTreeMap<String, Meta>,
}

/// One change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    /// `added`, `removed`, `content`, `mode`, `owner` or `type`.
    pub what: String,
    /// The path (a name from the server: shown as plain text).
    pub path: String,
    /// What it was.
    pub before: Option<Meta>,
    /// What it is.
    pub after: Option<Meta>,
    /// Before and after, for text files.
    pub diff: Option<String>,
}

/// The result of one look.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Report {
    /// Unix time of the look.
    pub time: u64,
    /// How many files were fingerprinted.
    pub checked: usize,
    /// What changed.
    pub changes: Vec<Change>,
    /// Plain notes.
    pub notes: Vec<String>,
}

/// SHA-256, so Guard needs no outside program for fingerprints.
#[must_use]
pub fn sha256(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 64];
        for (i, c) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [
                t1.wrapping_add(t2),
                v[0],
                v[1],
                v[2],
                v[3].wrapping_add(t1),
                v[4],
                v[5],
                v[6],
            ];
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(v[i]);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

/// Files whose content Guard fingerprints but never copies.
#[must_use]
pub fn secret_looking(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let name = p.rsplit('/').next().unwrap_or("");
    name.contains("shadow")
        || name.contains("secret")
        || name.contains("password")
        || name.contains("passwd") && !name.starts_with("passwd")
        || name.contains("private")
        || name.starts_with(".env")
        || name.ends_with(".env")
        || name.ends_with(".key")
        || name.ends_with(".pem")
        || name.ends_with(".p12")
        || name.ends_with(".pfx")
        || name.starts_with("id_")
        || name.ends_with("_key")
        || name == ".htpasswd"
        || name == "wp-config.php"
        || p.contains("/ssl/private/")
}

fn wanted(path: &str, set: &str) -> bool {
    if NOISY.contains(&path) {
        return false;
    }
    match set {
        "ssh" if path.contains("/.ssh/") => {
            let name = path.rsplit('/').next().unwrap_or("");
            name.starts_with("authorized_keys") || name == "config"
        }
        _ => true,
    }
}

fn meta_of(path: &Path, want_hash: bool) -> Option<(Meta, Option<Vec<u8>>)> {
    let m = std::fs::symlink_metadata(path).ok()?;
    let ft = m.file_type();
    let kind;
    let mut sha = String::new();
    let mut body = None;
    if ft.is_symlink() {
        kind = "link";
        sha = sha256(std::fs::read_link(path).ok()?.to_string_lossy().as_bytes());
    } else if ft.is_dir() {
        kind = "dir";
    } else if ft.is_file() {
        kind = "file";
        if want_hash && m.len() <= MAX_HASH {
            let data = std::fs::read(path).ok()?;
            sha = sha256(&data);
            if m.len() <= MAX_COPY {
                body = Some(data);
            }
        } else if !want_hash {
            sha = String::new();
        } else {
            sha = format!("big:{}:{}", m.len(), m.mtime());
        }
    } else {
        return None;
    }
    Some((
        Meta {
            kind: kind.into(),
            sha,
            mode: m.permissions().mode() & 0o7777,
            uid: m.uid(),
            gid: m.gid(),
            size: m.len(),
        },
        body,
    ))
}

fn walk(dir: &Path, set: &str, out: &mut Vec<PathBuf>, depth: u32) {
    if depth > 12 || out.len() >= MAX_FILES {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        let s = p.to_string_lossy().into_owned();
        if !wanted(&s, set) && !p.is_dir() {
            continue;
        }
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() {
            out.push(p.clone());
            walk(&p, set, out, depth + 1);
        } else {
            out.push(p);
        }
        if out.len() >= MAX_FILES {
            return;
        }
    }
}

fn paths_for(sets: &[String]) -> Vec<String> {
    let mut all = BTreeSet::new();
    for id in sets {
        let Some((_, _, roots)) = SETS.iter().find(|(i, _, _)| i == id) else {
            continue;
        };
        for r in *roots {
            for root in expand(r) {
                if !root.exists() {
                    continue;
                }
                let mut v = vec![root.clone()];
                walk(&root, id, &mut v, 0);
                for p in v {
                    let s = p.to_string_lossy().into_owned();
                    if wanted(&s, id) {
                        all.insert(s);
                    }
                }
            }
        }
    }
    all.into_iter().collect()
}

/// Turns `/home/*/.ssh` into one path per home folder.
fn expand(root: &str) -> Vec<PathBuf> {
    match root.split_once("/*") {
        Some((base, rest)) => std::fs::read_dir(base)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| PathBuf::from(format!("{}{rest}", e.path().display())))
            .collect(),
        None => vec![PathBuf::from(root)],
    }
}

fn copy_dir() -> PathBuf {
    Path::new(DIR).join("copies")
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
        let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
    }
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(data)?;
    std::fs::rename(tmp, path)
}

/// Looks at the disk now. With `keep_copies`, small text files are copied for later diffs.
fn scan(sets: &[String], keep_copies: bool) -> (BTreeMap<String, Meta>, Vec<String>) {
    let mut files = BTreeMap::new();
    let paths = paths_for(sets);
    let mut notes = Vec::new();
    if paths.len() >= MAX_FILES {
        notes.push(format!("Only the first {MAX_FILES} files were looked at."));
    }
    for p in paths {
        let Some((m, body)) = meta_of(Path::new(&p), true) else {
            continue;
        };
        if keep_copies
            && let Some(b) = body
            && !secret_looking(&p)
            && is_text(&b)
        {
            let _ = write_private(&copy_dir().join(&m.sha), &b);
        }
        files.insert(p, m);
    }
    (files, notes)
}

fn is_text(b: &[u8]) -> bool {
    !b.iter().take(8192).any(|c| *c == 0) && std::str::from_utf8(b).is_ok()
}

/// A short before and after view of a text change, with two lines around each change.
#[must_use]
pub fn line_diff(old: &str, new: &str) -> String {
    let a: Vec<&str> = old.lines().take(MAX_DIFF_LINES).collect();
    let b: Vec<&str> = new.lines().take(MAX_DIFF_LINES).collect();
    let (n, m) = (a.len(), b.len());
    let mut t = vec![vec![0u16; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            t[i][j] = if a[i] == b[j] {
                t[i + 1][j + 1] + 1
            } else {
                t[i + 1][j].max(t[i][j + 1])
            };
        }
    }
    let mut ops: Vec<(char, &str)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a[i] == b[j] {
            ops.push((' ', a[i]));
            i += 1;
            j += 1;
        } else if t[i + 1][j] >= t[i][j + 1] {
            ops.push(('-', a[i]));
            i += 1;
        } else {
            ops.push(('+', b[j]));
            j += 1;
        }
    }
    ops.extend(a[i..].iter().map(|l| ('-', *l)));
    ops.extend(b[j..].iter().map(|l| ('+', *l)));
    let keep: Vec<bool> = (0..ops.len())
        .map(|k| {
            ops[k.saturating_sub(2)..(k + 3).min(ops.len())]
                .iter()
                .any(|(c, _)| *c != ' ')
        })
        .collect();
    let mut out = String::new();
    let mut gap = false;
    let mut lines = 0;
    for (k, (c, l)) in ops.iter().enumerate() {
        if !keep[k] {
            gap = true;
            continue;
        }
        if gap && !out.is_empty() {
            out.push_str("  ...\n");
        }
        gap = false;
        out.push_str(&format!("{c} {}\n", sanitize::clean(l)));
        lines += 1;
        if lines >= 200 {
            out.push_str("  ... (shortened)\n");
            break;
        }
    }
    out
}

/// Compares what is on disk with the record. Pure on its inputs, so it is tested without a disk.
#[must_use]
pub fn compare(
    old: &BTreeMap<String, Meta>,
    new: &BTreeMap<String, Meta>,
    diff_for: &dyn Fn(&str, &Meta, &Meta) -> Option<String>,
) -> Vec<Change> {
    let mut v = Vec::new();
    for (p, n) in new {
        match old.get(p) {
            None => v.push(Change {
                what: "added".into(),
                path: p.clone(),
                before: None,
                after: Some(n.clone()),
                diff: None,
            }),
            Some(o) if o != n => {
                let what = if o.kind != n.kind {
                    "type"
                } else if o.sha != n.sha {
                    "content"
                } else if (o.uid, o.gid) != (n.uid, n.gid) {
                    "owner"
                } else {
                    "mode"
                };
                v.push(Change {
                    what: what.into(),
                    path: p.clone(),
                    before: Some(o.clone()),
                    after: Some(n.clone()),
                    diff: if what == "content" {
                        diff_for(p, o, n)
                    } else {
                        None
                    },
                });
            }
            Some(_) => {}
        }
    }
    for (p, o) in old {
        if !new.contains_key(p) {
            v.push(Change {
                what: "removed".into(),
                path: p.clone(),
                before: Some(o.clone()),
                after: None,
                diff: None,
            });
        }
    }
    v.sort_by(|a, b| a.path.cmp(&b.path));
    v
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The record, if watching has been started.
#[must_use]
pub fn baseline() -> Option<Baseline> {
    serde_json::from_str(&std::fs::read_to_string(Path::new(DIR).join("baseline.json")).ok()?).ok()
}

fn save_baseline(b: &Baseline) -> std::io::Result<()> {
    let p = Path::new(DIR).join("baseline.json");
    if p.exists() {
        let _ = std::fs::copy(&p, Path::new(DIR).join("baseline.previous.json"));
    }
    write_private(&p, serde_json::to_string(b)?.as_bytes())
}

/// Starts watching these sets and takes the first record.
pub fn start(sets: &[String]) -> Result<String, String> {
    let ids: Vec<String> = sets
        .iter()
        .filter(|s| SETS.iter().any(|(i, _, _)| i == s))
        .cloned()
        .collect();
    if ids.is_empty() {
        return Err("Pick at least one place to watch.".into());
    }
    let (files, notes) = scan(&ids, true);
    let b = Baseline {
        sets: ids,
        time: now(),
        files,
    };
    save_baseline(&b).map_err(|e| format!("could not save Guard's record: {e}"))?;
    let _ = std::fs::remove_file(Path::new(DIR).join("last.json"));
    let _ = std::fs::remove_file(Path::new(DIR).join("alerted"));
    prune_copies(&b);
    Ok(format!(
        "Watching {} files. This is now the normal state: from here on Guard tells you what differs.\n{}",
        b.files.len(),
        notes.join("\n")
    ))
}

fn prune_copies(b: &Baseline) {
    let keep: BTreeSet<&str> = b.files.values().map(|m| m.sha.as_str()).collect();
    for e in std::fs::read_dir(copy_dir())
        .into_iter()
        .flatten()
        .flatten()
    {
        if !keep.contains(e.file_name().to_string_lossy().as_ref()) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Stops watching and forgets the record.
pub fn stop() -> String {
    let _ = std::fs::remove_dir_all(DIR);
    "File watch is off and Guard's record was deleted. Your files were never touched.".into()
}

/// Looks now and saves the result.
pub fn check() -> Result<Report, String> {
    let b = baseline().ok_or("File watch is not started. Start it first.")?;
    let (files, notes) = scan(&b.sets, false);
    let old_files = b.files.clone();
    let changes = compare(&old_files, &files, &|path, o, n| {
        if o.kind != "file" || n.kind != "file" || secret_looking(path) {
            return None;
        }
        let before = std::fs::read(copy_dir().join(&o.sha)).ok()?;
        let after = std::fs::read(path).ok()?;
        if !is_text(&before) || !is_text(&after) || after.len() as u64 > MAX_COPY {
            return None;
        }
        Some(line_diff(
            &String::from_utf8_lossy(&before),
            &String::from_utf8_lossy(&after),
        ))
    });
    let r = Report {
        time: now(),
        checked: files.len(),
        changes,
        notes,
    };
    let _ = write_private(
        &Path::new(DIR).join("last.json"),
        serde_json::to_string(&r)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    );
    Ok(r)
}

/// The last look.
#[must_use]
pub fn last() -> Option<Report> {
    serde_json::from_str(&std::fs::read_to_string(Path::new(DIR).join("last.json")).ok()?).ok()
}

/// Accepts what is on disk now as the normal state.
pub fn accept() -> Result<String, String> {
    let b = baseline().ok_or("File watch is not started.")?;
    let (files, _) = scan(&b.sets, true);
    let nb = Baseline {
        sets: b.sets,
        time: now(),
        files,
    };
    save_baseline(&nb).map_err(|e| e.to_string())?;
    prune_copies(&nb);
    let _ = std::fs::remove_file(Path::new(DIR).join("last.json"));
    let _ = std::fs::remove_file(Path::new(DIR).join("alerted"));
    Ok("The current state is now the normal state. Guard's record changed; your files did not. The previous record is kept as baseline.previous.json.".into())
}

/// Plain words for one change.
#[must_use]
pub fn describe(c: &Change) -> String {
    let m = |x: &Option<Meta>| {
        x.as_ref().map_or(String::new(), |m| {
            format!("{:o} owner {}:{}", m.mode, m.uid, m.gid)
        })
    };
    match c.what.as_str() {
        "added" => format!("new: {}", sanitize::clean(&c.path)),
        "removed" => format!("removed: {}", sanitize::clean(&c.path)),
        "content" => format!("changed: {}", sanitize::clean(&c.path)),
        "mode" => format!(
            "permissions changed: {} ({} -> {})",
            sanitize::clean(&c.path),
            m(&c.before),
            m(&c.after)
        ),
        "owner" => format!(
            "owner changed: {} ({} -> {})",
            sanitize::clean(&c.path),
            m(&c.before),
            m(&c.after)
        ),
        _ => format!("kind changed: {}", sanitize::clean(&c.path)),
    }
}

/// What `guard watch` calls each round. Looks at most once an hour and alerts once per set of changes.
#[must_use]
pub fn due(alert_on: bool) -> Option<crate::alerts::Alert> {
    baseline()?;
    let stale = last().is_none_or(|l| now().saturating_sub(l.time) > 3600);
    if !stale {
        return None;
    }
    let r = check().ok()?;
    if r.changes.is_empty() || !alert_on {
        return None;
    }
    let key: String = r
        .changes
        .iter()
        .map(|c| format!("{}:{}", c.what, c.path))
        .collect::<Vec<_>>()
        .join("\n");
    let alerted = Path::new(DIR).join("alerted");
    if std::fs::read_to_string(&alerted).ok().as_deref() == Some(key.as_str()) {
        return None;
    }
    let _ = write_private(&alerted, key.as_bytes());
    let lines: Vec<String> = r.changes.iter().take(8).map(describe).collect();
    Some(crate::alerts::Alert {
        title: format!("{} watched files changed", r.changes.len()),
        body: format!(
            "{}. If you did these changes, accept them on the File watch page. If you did not, treat the server as possibly broken into.",
            lines.join("; ")
        ),
    })
}

/// `guard fim ...`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["status"] => {
            println!(
                "{}",
                serde_json::to_string(&baseline().map(|b| (b.sets, b.time, b.files.len())))?
            );
            Ok(0)
        }
        ["start", sets @ ..] => {
            let s: Vec<String> = sets.iter().map(|s| (*s).to_owned()).collect();
            println!("{}", start(&s).map_err(anyhow::Error::msg)?);
            Ok(0)
        }
        ["stop"] => {
            println!("{}", stop());
            Ok(0)
        }
        ["check"] => {
            let r = check().map_err(anyhow::Error::msg)?;
            if r.changes.is_empty() {
                println!("Nothing changed in {} watched files.", r.checked);
            }
            for c in &r.changes {
                println!("{}", describe(c));
                if let Some(d) = &c.diff {
                    print!("{d}");
                }
            }
            Ok(u8::from(!r.changes.is_empty()))
        }
        ["check", "--json"] => {
            let r = check().map_err(anyhow::Error::msg)?;
            println!("{}", serde_json::to_string(&r)?);
            Ok(0)
        }
        ["last", "--json"] => {
            println!("{}", serde_json::to_string(&last())?);
            Ok(0)
        }
        ["accept"] => {
            println!("{}", accept().map_err(anyhow::Error::msg)?);
            Ok(0)
        }
        _ => anyhow::bail!(
            "usage: guard fim status | start <system|ssh|systemd|web>... | stop | check [--json] | last --json | accept"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(sha: &str, mode: u32, uid: u32) -> Meta {
        Meta {
            kind: "file".into(),
            sha: sha.into(),
            mode,
            uid,
            gid: 0,
            size: 1,
        }
    }

    #[test]
    fn sha256_matches_the_known_answers() {
        assert_eq!(
            sha256(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256(&[b'a'; 1000]),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
    }

    #[test]
    fn every_kind_of_change_is_named() {
        let old: BTreeMap<String, Meta> = [
            ("/etc/a".to_owned(), m("1", 0o644, 0)),
            ("/etc/b".to_owned(), m("1", 0o644, 0)),
            ("/etc/c".to_owned(), m("1", 0o644, 0)),
            ("/etc/gone".to_owned(), m("1", 0o644, 0)),
            ("/etc/same".to_owned(), m("1", 0o644, 0)),
        ]
        .into();
        let new: BTreeMap<String, Meta> = [
            ("/etc/a".to_owned(), m("2", 0o644, 0)),
            ("/etc/b".to_owned(), m("1", 0o666, 0)),
            ("/etc/c".to_owned(), m("1", 0o644, 1000)),
            ("/etc/new".to_owned(), m("3", 0o644, 0)),
            ("/etc/same".to_owned(), m("1", 0o644, 0)),
        ]
        .into();
        let c = compare(&old, &new, &|_, _, _| Some("d".into()));
        let w: Vec<(&str, &str)> = c
            .iter()
            .map(|c| (c.path.as_str(), c.what.as_str()))
            .collect();
        assert_eq!(
            w,
            vec![
                ("/etc/a", "content"),
                ("/etc/b", "mode"),
                ("/etc/c", "owner"),
                ("/etc/gone", "removed"),
                ("/etc/new", "added")
            ]
        );
        assert_eq!(c[0].diff.as_deref(), Some("d"));
        assert!(c[1].diff.is_none());
        assert!(
            describe(&c[1]).contains("644 owner 0:0 -> 666 owner 0:0"),
            "{}",
            describe(&c[1])
        );
    }

    #[test]
    fn the_diff_shows_only_what_changed_with_context() {
        let old = "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n";
        let new = "a\nb\nc\nd\nE\nf\ng\nh\ni\nj\nk\n";
        let d = line_diff(old, new);
        assert!(
            d.contains("- e\n") && d.contains("+ E\n") && d.contains("+ k\n"),
            "{d}"
        );
        assert!(!d.contains("  a\n"), "{d}");
        assert_eq!(line_diff("x\n", "x\n"), "");
    }

    #[test]
    fn secrets_are_never_copied_and_noise_is_skipped() {
        for p in [
            "/etc/shadow",
            "/etc/ssl/private/x.pem",
            "/var/www/.env",
            "/root/.ssh/id_ed25519",
            "/etc/ssh/ssh_host_rsa_key",
            "/var/www/wp-config.php",
            "/etc/nginx/.htpasswd",
        ] {
            assert!(secret_looking(p), "{p}");
        }
        for p in [
            "/etc/passwd",
            "/etc/ssh/sshd_config",
            "/etc/hosts",
            "/root/.ssh/authorized_keys",
        ] {
            assert!(!secret_looking(p), "{p}");
        }
        assert!(!wanted("/etc/resolv.conf", "system"));
        assert!(wanted("/home/u/.ssh/authorized_keys", "ssh"));
        assert!(!wanted("/home/u/.ssh/known_hosts", "ssh"));
    }
}

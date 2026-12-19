//! Lock down secret files (`.env`, keys, tokens) that other users on the server can read.
//!
//! Guard only removes group and other permissions (`chmod go-rwx`). It never reads, moves or edits a file's
//! content, follows no symlink, and writes down the old permissions first so `guard secretsusage: guard secrets plan | hash | lock <hash> | restore` puts them back.

use std::fmt::Write as _;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::sanitize;

/// Where the old permissions are kept (root only).
pub const DIR: &str = "/var/lib/guard/secrets";
/// The journal file inside `DIR`.
pub const JOURNAL: &str = "/var/lib/guard/secrets/journal";
/// Shared history file (same one the add-ons use).
const HISTORY: &str = "/var/lib/guard/addons/history.log";

/// One file that would be locked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// Exact path.
    pub path: PathBuf,
    /// Permission bits now.
    pub mode: u32,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// Device and inode, so the file can be recognised again.
    pub id: (u64, u64),
}

impl Candidate {
    /// Permission bits after the fix: the owner keeps what they had, nobody else gets anything.
    #[must_use]
    pub fn locked_mode(&self) -> u32 {
        self.mode & 0o700
    }
}

/// Reads one path without following a symlink; only an ordinary file counts.
fn inspect(path: &Path) -> Option<Candidate> {
    let md = std::fs::symlink_metadata(path).ok()?;
    if !md.is_file() {
        return None;
    }
    Some(Candidate {
        path: path.to_owned(),
        mode: md.mode() & 0o7777,
        uid: md.uid(),
        gid: md.gid(),
        id: (md.dev(), md.ino()),
    })
}

/// Files the scan found that Guard can lock, from a list of paths.
#[must_use]
pub fn candidates_from(paths: &[PathBuf]) -> Vec<Candidate> {
    paths
        .iter()
        .filter_map(|p| inspect(p))
        .filter(|c| c.locked_mode() != c.mode)
        .collect()
}

/// The files Guard would lock on this server, and whether the scan stopped early.
#[must_use]
pub fn candidates() -> (Vec<Candidate>, bool) {
    let (paths, limited) = crate::secrets::overexposed_paths(&vps_ready::sys::RealFs::new("/"));
    (candidates_from(&paths), limited)
}

/// The plan as plain text (also what the hash is made from).
#[must_use]
pub fn plan_text(list: &[Candidate], limited: bool) -> String {
    if list.is_empty() {
        return "Nothing to lock. No secret-looking file is readable by other users.\n".into();
    }
    let mut s = format!(
        "Remove group and other access from {} file(s). Their content is not touched.\n",
        list.len()
    );
    for c in list {
        let _ = writeln!(
            s,
            "  {}  {:04o} -> {:04o}  (owner uid {})",
            sanitize::clean(&c.path.to_string_lossy()),
            c.mode,
            c.locked_mode(),
            c.uid
        );
    }
    if limited {
        s.push_str("The scan stopped early, so there may be more. Run it again afterwards.\n");
    }
    s
}

fn journal_line(c: &Candidate) -> String {
    format!(
        "{}\t{:o}\t{:o}\t{}\t{}\t{}",
        c.path.display(),
        c.mode,
        c.locked_mode(),
        c.id.0,
        c.id.1,
        c.uid
    )
}

/// Applies the fix to the planned files. Returns lines saying what happened.
pub fn lock(list: &[Candidate], journal: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for c in list {
        let shown = sanitize::clean(&c.path.to_string_lossy());
        // Same file as when it was planned? (not swapped for a symlink or another file)
        let Some(now) = inspect(&c.path).filter(|n| n.id == c.id && n.mode == c.mode) else {
            out.push(format!("{shown}: skipped, it changed since the plan"));
            continue;
        };
        let file = match std::fs::File::open(&now.path) {
            Ok(f) => f,
            Err(e) => {
                out.push(format!("{shown}: skipped ({e})"));
                continue;
            }
        };
        // Act on the opened file, and check it is still the one we looked at.
        match file.metadata() {
            Ok(m) if m.is_file() && (m.dev(), m.ino()) == c.id => {}
            _ => {
                out.push(format!("{shown}: skipped, it changed since the plan"));
                continue;
            }
        }
        if let Some(parent) = journal.parent() {
            let _ = std::fs::DirBuilder::new().recursive(true).create(parent);
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
        let saved = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(journal)
            .and_then(|mut j| writeln!(j, "{}", journal_line(c)));
        if let Err(e) = saved {
            out.push(format!(
                "{shown}: skipped, could not save the old permissions ({e})"
            ));
            continue;
        }
        match file.set_permissions(std::fs::Permissions::from_mode(c.locked_mode())) {
            Ok(()) => out.push(format!(
                "{shown}: {:04o} -> {:04o}",
                c.mode,
                c.locked_mode()
            )),
            Err(e) => out.push(format!("{shown}: failed ({e})")),
        }
    }
    out
}

/// Puts back the permissions saved in the journal, for files still as Guard left them.
pub fn restore(journal: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(journal).unwrap_or_default();
    let mut out = Vec::new();
    let mut keep = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let f: Vec<&str> = line.split('\t').collect();
        let [path, old, set, dev, ino, _uid] = f.as_slice() else {
            continue;
        };
        let (Ok(old), Ok(set), Ok(dev), Ok(ino)) = (
            u32::from_str_radix(old, 8),
            u32::from_str_radix(set, 8),
            dev.parse::<u64>(),
            ino.parse::<u64>(),
        ) else {
            continue;
        };
        let shown = sanitize::clean(path);
        let Some(now) = inspect(Path::new(path)) else {
            out.push(format!("{shown}: gone, nothing to put back"));
            continue;
        };
        if now.id != (dev, ino) {
            out.push(format!("{shown}: is a different file now, left alone"));
        } else if now.mode != set {
            out.push(format!(
                "{shown}: permissions were changed by someone else, left alone"
            ));
        } else if let Err(e) = std::fs::File::open(path)
            .and_then(|f| f.set_permissions(std::fs::Permissions::from_mode(old)))
        {
            out.push(format!("{shown}: could not put back ({e})"));
            keep.push(line.to_owned());
        } else {
            out.push(format!("{shown}: {set:04o} -> {old:04o}"));
        }
    }
    if keep.is_empty() {
        let _ = std::fs::remove_file(journal);
    } else {
        let _ = std::fs::write(journal, format!("{}\n", keep.join("\n")));
    }
    out
}

/// How many locked files can still be put back.
#[must_use]
pub fn restorable(journal: &Path) -> usize {
    std::fs::read_to_string(journal)
        .map_or(0, |t| t.lines().filter(|l| !l.trim().is_empty()).count())
}

fn note_history(what: &str) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    crate::chain::append(
        std::path::Path::new(HISTORY),
        &format!("{}  {what}", crate::rescue::format_unix(now)),
    );
}

/// `guard secrets plan | lock <hash> | restore`. Needs root.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let journal = Path::new(JOURNAL);
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["plan"] => {
            let (list, limited) = candidates();
            print!("{}", plan_text(&list, limited));
        }
        ["hash"] => {
            let (list, limited) = candidates();
            println!(
                "{}",
                crate::ui::helper::plan_hash(&plan_text(&list, limited))
            );
        }
        ["lock", hash] => {
            let (list, limited) = candidates();
            if crate::ui::helper::plan_hash(&plan_text(&list, limited)) != *hash {
                println!("The plan changed since you looked at it. Open it again.");
                return Ok(1);
            }
            let done = lock(&list, journal);
            for l in &done {
                println!("{l}");
            }
            let n = done.iter().filter(|l| l.contains(" -> ")).count();
            note_history(&format!("lock secrets: {n} file(s) locked"));
        }
        ["count"] => println!("{}", restorable(journal)),
        ["restore"] => {
            let done = restore(journal);
            for l in &done {
                println!("{l}");
            }
            if done.is_empty() {
                println!("Nothing to put back.");
            }
            let n = done.iter().filter(|l| l.contains(" -> ")).count();
            note_history(&format!("restore secrets: {n} file(s) put back"));
        }
        _ => anyhow::bail!("usage: guard secrets plan | lock <hash> | restore"),
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("guard-secfix-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn mk(dir: &Path, name: &str, mode: u32) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, "SECRET=1\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    fn mode_of(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().mode() & 0o7777
    }

    #[test]
    fn lock_removes_group_and_other_and_restore_puts_it_back() {
        let d = tmp("round");
        let a = mk(&d, ".env", 0o644);
        let b = mk(&d, "key.pem", 0o640);
        let c = mk(&d, "tight.env", 0o600);
        let j = d.join("journal");
        let list = candidates_from(&[a.clone(), b.clone(), c.clone()]);
        assert_eq!(list.len(), 2, "an already tight file is not listed");
        let done = lock(&list, &j);
        assert!(done.iter().all(|l| l.contains(" -> ")), "{done:?}");
        assert_eq!(
            (mode_of(&a), mode_of(&b), mode_of(&c)),
            (0o600, 0o600, 0o600)
        );
        assert_eq!(restorable(&j), 2);
        assert_eq!(
            std::fs::read_to_string(&a).unwrap(),
            "SECRET=1\n",
            "content untouched"
        );
        let back = restore(&j);
        assert_eq!(back.len(), 2);
        assert_eq!((mode_of(&a), mode_of(&b)), (0o644, 0o640));
        assert!(!j.exists());
    }

    #[test]
    fn a_symlink_is_never_followed() {
        let d = tmp("link");
        let real = mk(&d, "real", 0o644);
        let link = d.join(".env");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(candidates_from(&[link]).is_empty());
        assert_eq!(mode_of(&real), 0o644);
    }

    #[test]
    fn a_file_swapped_after_the_plan_is_skipped() {
        let d = tmp("swap");
        let a = mk(&d, ".env", 0o644);
        let list = candidates_from(std::slice::from_ref(&a));
        let other = mk(&d, "other", 0o644);
        std::fs::remove_file(&a).unwrap();
        std::fs::rename(&other, &a).unwrap();
        let done = lock(&list, &d.join("journal"));
        assert!(done[0].contains("changed since the plan"), "{done:?}");
        assert_eq!(mode_of(&a), 0o644);
    }

    #[test]
    fn restore_leaves_a_file_someone_else_changed() {
        let d = tmp("other");
        let a = mk(&d, ".env", 0o644);
        let j = d.join("journal");
        lock(&candidates_from(std::slice::from_ref(&a)), &j);
        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o400)).unwrap();
        let back = restore(&j);
        assert!(back[0].contains("left alone"), "{back:?}");
        assert_eq!(mode_of(&a), 0o400);
    }

    #[test]
    fn plan_text_lists_files_and_changes_when_modes_change() {
        let d = tmp("plan");
        let a = mk(&d, ".env", 0o664);
        let list = candidates_from(std::slice::from_ref(&a));
        let t = plan_text(&list, false);
        assert!(t.contains("0664 -> 0600") && t.contains(".env"));
        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_ne!(t, plan_text(&candidates_from(&[a]), false));
        assert!(plan_text(&[], false).starts_with("Nothing to lock"));
    }
}

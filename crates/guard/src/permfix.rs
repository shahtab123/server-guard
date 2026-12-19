//! Tighten who can edit scheduled jobs and SSH key lists.
//!
//! Guard only removes the write bit from group and others (`chmod go-w`) on cron files, `authorized_keys` files and their
//! `.ssh` folders. It never reads, moves or edits content, follows no symlink, and writes down the old permissions
//! first so `guard perms restore` puts them back.

use std::fmt::Write as _;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::sanitize;

/// Where the old permissions are kept (root only).
pub const JOURNAL: &str = "/var/lib/guard/perms/journal";
const HISTORY: &str = "/var/lib/guard/addons/history.log";

/// One file or folder that would be tightened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// Exact path.
    pub path: PathBuf,
    /// Permission bits now.
    pub mode: u32,
    /// Device and inode, so it can be recognised again.
    pub id: (u64, u64),
    /// Permission bits this fix takes away (group and others write for the built-in fix).
    pub drop: u32,
}

impl Candidate {
    /// Permission bits after the fix.
    #[must_use]
    pub fn new_mode(&self) -> u32 {
        self.mode & !self.drop
    }
}

fn inspect(path: &Path) -> Option<Candidate> {
    inspect_dropping(path, 0o022)
}

/// Like `inspect`, for a fix that takes away the given permission bits.
#[must_use]
pub fn inspect_dropping(path: &Path, drop: u32) -> Option<Candidate> {
    let md = std::fs::symlink_metadata(path).ok()?;
    if !(md.is_file() || md.is_dir()) {
        return None;
    }
    Some(Candidate {
        path: path.to_owned(),
        mode: md.mode() & 0o7777,
        id: (md.dev(), md.ino()),
        drop,
    })
}

/// The ones in `paths` that others can currently write.
#[must_use]
pub fn candidates_from(paths: &[PathBuf]) -> Vec<Candidate> {
    paths
        .iter()
        .filter_map(|p| inspect(p))
        .filter(|c| c.new_mode() != c.mode)
        .collect()
}

/// Every cron file, `authorized_keys` file and `.ssh` folder that may need tightening.
#[must_use]
pub fn watched_paths(root: &Path) -> Vec<PathBuf> {
    let at = |p: &str| root.join(p.trim_start_matches('/'));
    let mut v = vec![at("/etc/crontab")];
    for d in [
        "/etc/cron.d",
        "/etc/cron.hourly",
        "/etc/cron.daily",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
    ] {
        if let Ok(rd) = std::fs::read_dir(at(d)) {
            let mut e: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            e.sort();
            v.extend(e);
        }
    }
    let mut homes = vec![at("/root")];
    if let Ok(rd) = std::fs::read_dir(at("/home")) {
        let mut e: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        e.sort();
        homes.extend(e);
    }
    for h in homes {
        v.push(h.join(".ssh"));
        v.push(h.join(".ssh/authorized_keys"));
    }
    v
}

/// What Guard would tighten on this server.
#[must_use]
pub fn candidates() -> Vec<Candidate> {
    candidates_from(&watched_paths(Path::new("/")))
}

/// The plan as plain text (also what the hash is made from).
#[must_use]
pub fn plan_text(list: &[Candidate]) -> String {
    if list.is_empty() {
        return "Nothing to tighten. No scheduled job or SSH key list can be edited by other users.\n".into();
    }
    let mut s = format!(
        "Remove the right to write from group and others on {} item(s). Their content is not touched.\n",
        list.len()
    );
    for c in list {
        let _ = writeln!(
            s,
            "  {}  {:04o} -> {:04o}",
            sanitize::clean(&c.path.to_string_lossy()),
            c.mode,
            c.new_mode()
        );
    }
    s
}

fn journal_line(c: &Candidate) -> String {
    format!(
        "{}\t{:o}\t{:o}\t{}\t{}",
        c.path.display(),
        c.mode,
        c.new_mode(),
        c.id.0,
        c.id.1
    )
}

/// Applies the plan. Returns lines saying what happened.
pub fn apply(list: &[Candidate], journal: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for c in list {
        let shown = sanitize::clean(&c.path.to_string_lossy());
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
        match file.metadata() {
            Ok(m) if (m.dev(), m.ino()) == c.id => {}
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
        match file.set_permissions(std::fs::Permissions::from_mode(c.new_mode())) {
            Ok(()) => out.push(format!("{shown}: {:04o} -> {:04o}", c.mode, c.new_mode())),
            Err(e) => out.push(format!("{shown}: failed ({e})")),
        }
    }
    out
}

/// Puts back what the journal saved, for items still as Guard left them.
pub fn restore(journal: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(journal).unwrap_or_default();
    let (mut out, mut keep) = (Vec::new(), Vec::new());
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let f: Vec<&str> = line.split('\t').collect();
        let [path, old, set, dev, ino] = f.as_slice() else {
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
            out.push(format!("{shown}: is a different item now, left alone"));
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

/// How many changes can still be put back.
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
        Path::new(HISTORY),
        &format!("{}  {what}", crate::rescue::format_unix(now)),
    );
}

/// `guard perms plan | hash | apply <hash> | count | restore`. Needs root.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let journal = Path::new(JOURNAL);
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["plan"] => print!("{}", plan_text(&candidates())),
        ["hash"] => println!(
            "{}",
            crate::ui::helper::plan_hash(&plan_text(&candidates()))
        ),
        ["apply", hash] => {
            let list = candidates();
            if crate::ui::helper::plan_hash(&plan_text(&list)) != *hash {
                println!("The plan changed since you looked at it. Open it again.");
                return Ok(1);
            }
            let done = apply(&list, journal);
            for l in &done {
                println!("{l}");
            }
            note_history(&format!(
                "tighten permissions: {} item(s) changed",
                done.iter().filter(|l| l.contains(" -> ")).count()
            ));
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
            note_history(&format!(
                "restore permissions: {} item(s) put back",
                done.iter().filter(|l| l.contains(" -> ")).count()
            ));
        }
        _ => anyhow::bail!("usage: guard perms plan | apply <hash> | restore"),
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("guard-perms-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn mk(p: &Path, mode: u32) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, "x\n").unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn mode_of(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().mode() & 0o7777
    }

    #[test]
    fn writable_cron_and_key_files_are_found_tightened_and_put_back() {
        let d = tmp("round");
        let cron = d.join("etc/cron.d/job");
        let keys = d.join("home/bob/.ssh/authorized_keys");
        let fine = d.join("etc/cron.d/fine");
        mk(&cron, 0o666);
        mk(&keys, 0o664);
        mk(&fine, 0o644);
        std::fs::set_permissions(
            d.join("home/bob/.ssh"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        let list = candidates_from(&watched_paths(&d));
        let names: Vec<String> = list
            .iter()
            .map(|c| c.path.strip_prefix(&d).unwrap().display().to_string())
            .collect();
        assert_eq!(
            names,
            [
                "etc/cron.d/job",
                "home/bob/.ssh",
                "home/bob/.ssh/authorized_keys"
            ]
        );
        let j = d.join("journal");
        let done = apply(&list, &j);
        assert!(done.iter().all(|l| l.contains(" -> ")), "{done:?}");
        assert_eq!(
            (mode_of(&cron), mode_of(&keys), mode_of(&fine)),
            (0o644, 0o644, 0o644)
        );
        assert_eq!(mode_of(&d.join("home/bob/.ssh")), 0o755);
        assert_eq!(std::fs::read_to_string(&cron).unwrap(), "x\n");
        assert_eq!(restorable(&j), 3);
        assert_eq!(restore(&j).len(), 3);
        assert_eq!((mode_of(&cron), mode_of(&keys)), (0o666, 0o664));
        assert!(!j.exists());
        assert!(candidates_from(&[fine]).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_symlink_is_never_followed_and_a_changed_item_is_skipped() {
        let d = tmp("link");
        let real = d.join("real");
        mk(&real, 0o666);
        let link = d.join("etc/crontab");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(candidates_from(&[link]).is_empty());
        let list = candidates_from(std::slice::from_ref(&real));
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        let done = apply(&list, &d.join("j"));
        assert!(done[0].contains("changed since the plan"), "{done:?}");
        assert_eq!(mode_of(&real), 0o600);
        let _ = std::fs::remove_dir_all(&d);
    }
}

//! Container watch: tells you when a container appears that was not there before, or a container name
//! starts using a different image. A hacked server often gets a new container (a miner, a proxy) that the
//! owner never started. Read-only: it asks Docker for a list and keeps a short list of what it has seen.
//!
//! The first look only records what is there. Nothing is blocked or stopped.

use std::collections::BTreeSet;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::alerts::Alert;
use crate::sanitize;

/// Names and images seen so far, one `name image` per line.
pub const STATE: &str = "/var/lib/guard/containers.known";

/// Parses `docker ps -a --format '{{.Names}} {{.Image}}'` into `name image` pairs (plain characters only).
#[must_use]
pub fn parse(out: &str) -> BTreeSet<String> {
    let ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 200
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-/:@".contains(&b))
    };
    out.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let (n, i) = (it.next()?, it.next()?);
            (it.next().is_none() && ok(n) && ok(i)).then(|| format!("{n} {i}"))
        })
        .collect()
}

/// The pairs that are in `now` but not in `known`.
#[must_use]
pub fn new_ones(known: &BTreeSet<String>, now: &BTreeSet<String>) -> Vec<String> {
    now.difference(known).cloned().collect()
}

fn listing() -> Option<String> {
    let docker = ["/usr/bin/docker", "/usr/local/bin/docker"]
        .into_iter()
        .find(|p| Path::new(p).exists())?;
    let out = Command::new(docker)
        .args(["ps", "-a", "--format", "{{.Names}} {{.Image}}"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn save(set: &BTreeSet<String>) {
    let p = Path::new(STATE);
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let tmp = p.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let text: String = set.iter().map(|s| format!("{s}\n")).collect();
    if std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .is_ok()
    {
        let _ = std::fs::rename(tmp, p);
    }
}

/// Used by `guard watch` each round. Always keeps the list up to date; returns an alert only when `alert_on`.
#[must_use]
pub fn due(alert_on: bool) -> Option<Alert> {
    let now = parse(&listing()?);
    let first = !Path::new(STATE).exists();
    let known = parse(&std::fs::read_to_string(STATE).unwrap_or_default());
    let fresh = new_ones(&known, &now);
    if fresh.is_empty() && !first {
        return None;
    }
    let mut all = known;
    all.extend(now);
    save(&all);
    if first || !alert_on {
        return None;
    }
    let names: Vec<String> = fresh.iter().take(5).map(|s| sanitize::clean(s)).collect();
    Some(Alert {
        title: "A new container appeared".into(),
        body: format!(
            "{}. If you did not start it, look at it now: docker inspect <name>. This is not blocked or stopped.",
            names.join(", ")
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_new_pairs_count_and_odd_lines_are_dropped() {
        let known = parse("web nginx:1.25\ndb postgres:16\n");
        let now = parse(
            "web nginx:1.25\ndb postgres:16\nminer evil/xmrig:latest\nweb nginx:9\nbad;name x\nonlyname\n",
        );
        assert_eq!(
            new_ones(&known, &now),
            vec![
                "miner evil/xmrig:latest".to_owned(),
                "web nginx:9".to_owned()
            ]
        );
        assert_eq!(parse("a b c\n").len(), 0);
    }
}

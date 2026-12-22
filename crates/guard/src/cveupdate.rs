//! Controlled updates for the known flaws: plan first, then install only the packages that fix a
//! listed flaw, with the old versions saved so the update can be undone while the repositories
//! still carry them.
//!
//! Nothing is installed by the plan. The apply step re-plans and refuses if the plan changed, saves
//! the old versions before it starts, runs `apt-get install --only-upgrade` for exactly the
//! planned packages (no removals are ever accepted), and reads the versions back.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::sanitize;

/// Where the saved old versions live.
pub const DIR: &str = "/var/lib/guard/cve-updates";

/// One package that would change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    /// Package.
    pub name: String,
    /// Version installed now, or empty for a package that is new.
    pub old: String,
    /// Version the update installs.
    pub new: String,
}

/// A saved run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Run {
    /// Unix time it started.
    pub time: u64,
    /// What it changed.
    pub changes: Vec<Change>,
    /// The install finished and the new versions were read back.
    pub applied: bool,
    /// Rolled back.
    pub undone: bool,
}

fn sane(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 120
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.:~_".contains(c))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The changes the simulator reports, and whether it wanted to remove anything.
#[must_use]
pub fn parse_simulation(text: &str) -> (Vec<Change>, bool) {
    let mut v = Vec::new();
    let mut removes = false;
    for l in text.lines() {
        if l.starts_with("Remv ") {
            removes = true;
        }
        let Some(r) = l.strip_prefix("Inst ") else {
            continue;
        };
        let Some(name) = r.split_whitespace().next() else {
            continue;
        };
        let head = r.split_once('(').map_or(r, |(h, _)| h);
        let old = head
            .split_once('[')
            .and_then(|(_, t)| t.split_once(']'))
            .map_or("", |(o, _)| o.trim());
        let new = r
            .rsplit_once('(')
            .and_then(|(_, t)| t.split_whitespace().next())
            .unwrap_or("");
        if sane(name) && sane(new) && (old.is_empty() || sane(old)) {
            v.push(Change {
                name: name.to_owned(),
                old: old.to_owned(),
                new: new.to_owned(),
            });
        }
    }
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v.dedup_by(|a, b| a.name == b.name);
    (v, removes)
}

/// Plain-word plan text. Deterministic, so the page can hash it.
#[must_use]
pub fn plan_text(changes: &[Change], flaws: usize, reboot: bool) -> String {
    let mut t = format!(
        "These updates install the fixes for {flaws} known flaws. {} packages change:\n",
        changes.len()
    );
    for c in changes {
        if c.old.is_empty() {
            t.push_str(&format!("  + {} (new) {}\n", c.name, c.new));
        } else {
            t.push_str(&format!("  ~ {} {} -> {}\n", c.name, c.old, c.new));
        }
    }
    t.push_str("Nothing is removed. Only the packages above are touched; all other updates are left alone.\n");
    if reboot {
        t.push_str("At least one of them (kernel, C library or systemd) needs a reboot before it protects you. Guard does not reboot for you.\n");
    } else {
        t.push_str("Services that use the updated libraries may need a restart to pick them up.\n");
    }
    t.push_str("Before it starts Guard saves the old versions. Undo reinstalls them if your repositories still carry them; if a version is gone from the repositories, Undo says so and leaves that package as it is.\n");
    t
}

fn run(program: &str, args: &[&str]) -> (i32, String) {
    Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .output()
        .map_or((127, String::new()), |o| {
            let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
            s.push_str(&String::from_utf8_lossy(&o.stderr));
            (o.status.code().unwrap_or(1), s)
        })
}

/// Works out the plan from the last scan.
pub fn plan() -> Result<(Vec<Change>, String), String> {
    let last = crate::cves::last().ok_or("Look for known flaws first, on the Known flaws page.")?;
    let fixable: Vec<_> = last.flaws.iter().filter(|f| f.patch == "update").collect();
    if fixable.is_empty() {
        return Err(
            "Nothing in the last scan can be fixed by an update your server offers.".into(),
        );
    }
    let names: BTreeSet<&str> = fixable
        .iter()
        .flat_map(|f| f.upgrade.iter().map(String::as_str))
        .filter(|n| sane(n))
        .collect();
    if names.is_empty() {
        return Err("The last scan did not say which packages to update. Look again.".into());
    }
    let mut args = vec!["-s", "install", "--only-upgrade"];
    args.extend(names.iter().copied());
    let (code, out) = run("apt-get", &args);
    if code != 0 {
        return Err(format!(
            "apt could not plan these updates: {}. Run apt update and look again.",
            sanitize::clean(out.lines().rev().find(|l| !l.is_empty()).unwrap_or(""))
        ));
    }
    let (changes, removes) = parse_simulation(&out);
    if removes {
        return Err("These updates would remove packages, so Guard will not do them. Update in a terminal where you can see what goes.".into());
    }
    if changes.is_empty() {
        return Err("Everything in that list is already up to date. Look again.".into());
    }
    let reboot = changes.iter().any(|c| crate::cves::needs_reboot(&c.name));
    Ok((changes.clone(), plan_text(&changes, fixable.len(), reboot)))
}

fn save(r: &Run) -> std::io::Result<()> {
    std::fs::create_dir_all(DIR)?;
    std::fs::write(
        Path::new(DIR).join(format!("{}.json", r.time)),
        serde_json::to_string(r)?,
    )
}

/// Saved runs, newest first.
#[must_use]
pub fn history() -> Vec<Run> {
    let mut v: Vec<Run> = std::fs::read_dir(DIR)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| std::fs::read_to_string(e.path()).ok())
        .filter_map(|t| serde_json::from_str(&t).ok())
        .collect();
    v.sort_by_key(|r| std::cmp::Reverse(r.time));
    v
}

fn installed_version(name: &str) -> String {
    run("dpkg-query", &["-W", "-f=${Version}", name])
        .1
        .trim()
        .to_owned()
}

fn apply() -> Result<String, String> {
    if let Some(m) = crate::offline::refusal("download and install updates") {
        return Err(m);
    }
    let (changes, _) = plan()?;
    let mut r = Run {
        time: now(),
        changes: changes.clone(),
        applied: false,
        undone: false,
    };
    save(&r)
        .map_err(|e| format!("could not save the old versions, so nothing was installed: {e}"))?;
    let mut args = vec![
        "install",
        "-y",
        "--only-upgrade",
        "-o",
        "Dpkg::Options::=--force-confold",
        "-o",
        "Dpkg::Options::=--force-confdef",
    ];
    let names: Vec<String> = changes.iter().map(|c| c.name.clone()).collect();
    args.extend(names.iter().map(String::as_str));
    let (code, out) = run("apt-get", &args);
    let wrong: Vec<String> = changes
        .iter()
        .filter(|c| installed_version(&c.name) != c.new)
        .map(|c| c.name.clone())
        .collect();
    r.applied = code == 0 && wrong.is_empty();
    save(&r).map_err(|e| e.to_string())?;
    if !r.applied {
        return Err(format!(
            "The update did not finish (apt exit {code}). Not updated as planned: {}. Last lines: {}. Nothing was undone; run Undo to go back to the saved versions.",
            if wrong.is_empty() {
                "see apt's message".to_owned()
            } else {
                wrong.join(", ")
            },
            sanitize::clean(&out.lines().rev().take(3).collect::<Vec<_>>().join(" | "))
        ));
    }
    let mut t = format!(
        "Updated {} packages; the new versions were read back from the system.\n",
        changes.len()
    );
    t.push_str(if Path::new("/var/run/reboot-required").exists() {
        "This server now needs a reboot to finish. Guard does not reboot it for you.\n"
    } else {
        "Restart the services that use the updated libraries (or reboot at a quiet time).\n"
    });
    t.push_str(
        "Look for known flaws again to see what is left. Undo is on the Known flaws page.\n",
    );
    Ok(t)
}

fn undo() -> Result<String, String> {
    if let Some(m) = crate::offline::refusal("download older package versions") {
        return Err(m);
    }
    let mut runs = history();
    let Some(i) = runs.iter().position(|r| !r.undone) else {
        return Err("There is no update to undo.".into());
    };
    let mut r = runs.remove(i);
    let mut can = Vec::new();
    let mut gone = Vec::new();
    for c in r.changes.iter().filter(|c| !c.old.is_empty()) {
        if installed_version(&c.name) == c.old {
            continue;
        }
        let (_, pol) = run("apt-cache", &["policy", &c.name]);
        if pol.contains(&format!(" {} ", c.old)) || pol.contains(&format!(" {}\n", c.old)) {
            can.push(format!("{}={}", c.name, c.old));
        } else {
            gone.push(format!("{} {}", c.name, c.old));
        }
    }
    let mut t = String::new();
    if !can.is_empty() {
        let mut args = vec![
            "install",
            "-y",
            "--allow-downgrades",
            "-o",
            "Dpkg::Options::=--force-confold",
        ];
        args.extend(can.iter().map(String::as_str));
        let (code, out) = run("apt-get", &args);
        if code != 0 {
            return Err(format!(
                "The downgrade did not finish (apt exit {code}): {}",
                sanitize::clean(&out.lines().rev().take(3).collect::<Vec<_>>().join(" | "))
            ));
        }
        t.push_str(&format!(
            "Put back {} packages to the saved versions.\n",
            can.len()
        ));
    }
    if !gone.is_empty() {
        t.push_str(&format!(
            "Left as they are, because your repositories no longer carry the old version: {}.\n",
            gone.join(", ")
        ));
    }
    if can.is_empty() && gone.is_empty() {
        t.push_str("Everything already is at the saved versions.\n");
    }
    r.undone = true;
    save(&r).map_err(|e| e.to_string())?;
    Ok(t)
}

/// `guard cves update ...`.
pub fn cli(args: &[&str]) -> anyhow::Result<u8> {
    match args {
        ["plan"] => match plan() {
            Ok((_, text)) => {
                print!("{text}");
                Ok(0)
            }
            Err(e) => anyhow::bail!("{e}"),
        },
        ["apply"] => {
            anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
            print!("{}", apply().map_err(anyhow::Error::msg)?);
            Ok(0)
        }
        ["undo"] => {
            anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
            print!("{}", undo().map_err(anyhow::Error::msg)?);
            Ok(0)
        }
        ["history"] => {
            println!("{}", serde_json::to_string(&history())?);
            Ok(0)
        }
        _ => anyhow::bail!("usage: guard cves update plan | apply | undo | history"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_simulation_is_read_and_removals_are_noticed() {
        let t = "Inst libssl3 [3.0.9-1] (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])\nInst newdep (1.0 Debian:12 [amd64])\nConf libssl3 (x)\n";
        let (c, r) = parse_simulation(t);
        assert!(!r);
        assert_eq!(c.len(), 2);
        assert_eq!(
            c[1],
            Change {
                name: "newdep".into(),
                old: String::new(),
                new: "1.0".into()
            }
        );
        assert_eq!(c[0].old, "3.0.9-1");
        assert!(parse_simulation("Remv foo [1]\n").1);
        assert!(parse_simulation("Inst bad;rm [1] (2 x)\n").0.is_empty());
    }

    #[test]
    fn the_plan_text_is_plain_and_says_what_is_not_touched() {
        let c = vec![Change {
            name: "linux-image-amd64".into(),
            old: "1".into(),
            new: "2".into(),
        }];
        let t = plan_text(&c, 3, true);
        assert!(
            t.contains("fixes for 3 known flaws") && t.contains("~ linux-image-amd64 1 -> 2"),
            "{t}"
        );
        assert!(
            t.contains("Nothing is removed")
                && t.contains("needs a reboot")
                && t.contains("Undo reinstalls"),
            "{t}"
        );
        assert_eq!(t, plan_text(&c, 3, true));
    }
}

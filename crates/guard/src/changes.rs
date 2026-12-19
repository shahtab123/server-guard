//! `guard changes`: what is different since the last time you looked.
//!
//! Each run compares today's check with the one it saved last time (a plain file only root can read) and then
//! saves today's as the new starting point. `--peek` compares without saving.

use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::check::{CheckOptions, CheckReport, kev_options, run_check_on_root};
use crate::report::{ReportFormat, render_report};

/// Where the last check is kept.
pub const LAST: &str = "/var/lib/guard/last-check.json";

fn load(path: &Path) -> Option<CheckReport> {
    let md = std::fs::symlink_metadata(path).ok()?;
    if !md.is_file() || md.len() > 5_000_000 {
        return None;
    }
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

fn save(path: &Path, report: &CheckReport) -> anyhow::Result<()> {
    use std::io::Write as _;
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?
        .write_all(serde_json::to_string(report)?.as_bytes())?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// How long ago the file was written, in plain words.
#[must_use]
pub fn age_words(secs: u64) -> String {
    match secs {
        0..=89 => "a minute ago".into(),
        90..=5399 => format!("{} minutes ago", (secs + 30) / 60),
        5400..=129_599 => format!("{} hours ago", (secs + 1800) / 3600),
        _ => format!("{} days ago", (secs + 43_200) / 86_400),
    }
}

/// `sudo guard changes [--peek]`.
pub fn cli(peek: bool) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let options = CheckOptions {
        kev: kev_options(None, None, false, false, None),
        breakin: false,
    };
    let now = run_check_on_root(Path::new("/"), &options)?;
    let path = Path::new(LAST);
    let before = load(path);
    match &before {
        Some(b) => {
            let age = std::fs::metadata(path)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| SystemTime::now().duration_since(t).ok())
                .map_or(0, |d| d.as_secs());
            println!("Compared with the check from {}.\n", age_words(age));
            print!("{}", render_report(&now, ReportFormat::Text, Some(b))?);
        }
        None => {
            let _ = UNIX_EPOCH;
            println!("This is the first look, so there is nothing to compare with yet.\n");
            print!("{}", render_report(&now, ReportFormat::Text, None)?);
        }
    }
    if peek {
        println!("\n(--peek: this check was not saved.)");
    } else {
        save(path, &now)?;
        println!("\nSaved as the new starting point for the next time.");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn age_is_in_plain_words() {
        assert_eq!(age_words(5), "a minute ago");
        assert_eq!(age_words(600), "10 minutes ago");
        assert_eq!(age_words(7200), "2 hours ago");
        assert_eq!(age_words(3 * 86_400), "3 days ago");
    }

    #[test]
    fn a_missing_or_broken_file_is_no_baseline() {
        let d = std::env::temp_dir().join(format!("guard-changes-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        assert!(load(&d.join("none")).is_none());
        std::fs::write(d.join("bad"), "not json").unwrap();
        assert!(load(&d.join("bad")).is_none());
        std::os::unix::fs::symlink("/etc/passwd", d.join("link")).unwrap();
        assert!(
            load(&d.join("link")).is_none(),
            "a symlink is never followed"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

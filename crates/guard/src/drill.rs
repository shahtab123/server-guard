//! `guard drill`: harmless practice attacks that prove the protection works.
//!
//! Each step makes its own throwaway files in a private folder, checks that Guard notices, and cleans up.
//! Nothing real is touched: no real decoy, no real ban, no change to the firewall or to any user's files.
//! The one thing that leaves the server is a practice alert, sent only if an alert channel is set up.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::decoys;

/// How one step went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Guard noticed.
    Pass(String),
    /// Guard did not notice, or something broke.
    Fail(String),
    /// Not set up, so not tried.
    Skip(String),
}

/// The throwaway folder for one run (0700, removed at the end).
fn scratch(base: &Path) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let dir = base.join(format!("drill-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    Ok(dir)
}

/// A planted fake secret file is changed and then deleted; Guard must report both.
pub fn decoy_files(base: &Path) -> Outcome {
    let dir = match scratch(base) {
        Ok(d) => d,
        Err(e) => return Outcome::Fail(format!("could not make the practice folder: {e}")),
    };
    let result = decoy_files_in(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn decoy_files_in(dir: &Path) -> Outcome {
    let index = dir.join("index");
    let file = dir.join("backup.env");
    let path = file.to_string_lossy().into_owned();
    let planted = decoys::plant_into(
        std::slice::from_ref(&path),
        &decoys::seed(),
        &index,
        SystemTime::now(),
    );
    if planted.first().map(|(_, r)| r.as_str()) != Some("planted") {
        return Outcome::Fail(format!("could not plant a practice decoy: {planted:?}"));
    }
    if !decoys::look(&index).is_empty() {
        return Outcome::Fail("a decoy that nobody touched was reported (false alarm)".into());
    }
    if std::fs::OpenOptions::new()
        .append(true)
        .open(&file)
        .and_then(|mut f| std::io::Write::write_all(&mut f, b"x"))
        .is_err()
    {
        return Outcome::Fail("could not change the practice decoy".into());
    }
    let changed = decoys::look(&index);
    if !changed
        .iter()
        .any(|f| f.urgent && f.reason.contains("changed"))
    {
        return Outcome::Fail("a changed decoy was not noticed".into());
    }
    let _ = std::fs::remove_file(&file);
    let gone = decoys::look(&index);
    if !gone
        .iter()
        .any(|f| f.urgent && f.reason.contains("deleted"))
    {
        return Outcome::Fail("a deleted decoy was not noticed".into());
    }
    Outcome::Pass(
        "a practice decoy was planted, changed and deleted, and each change was reported".into(),
    )
}

/// A scanner probe is a quiet note; someone using the fake AI service is urgent; a repeat is not repeated.
pub fn fake_ai() -> Outcome {
    let mut seen = std::collections::BTreeMap::new();
    let probe = "203.0.113.9\tGET\t/api/tags\tdrill\t0";
    let used = "203.0.113.9\tPOST\t/api/generate\tdrill\t1";
    let Some(p) = decoys::on_hit(probe, &mut seen, 1000) else {
        return Outcome::Fail("a probe was not noticed".into());
    };
    if p.urgent {
        return Outcome::Fail("a mere probe was marked urgent".into());
    }
    let Some(u) = decoys::on_hit(used, &mut seen, 1000) else {
        return Outcome::Fail("using the fake AI service was not noticed".into());
    };
    if !u.urgent {
        return Outcome::Fail("using the fake AI service was not marked urgent".into());
    }
    if decoys::on_hit(used, &mut seen, 1005).is_some() {
        return Outcome::Fail("the same visit was reported twice in a row".into());
    }
    let (code, _, body) = decoys::answer("GET", "/api/tags", &decoys::seed());
    if code != 200 || body.is_empty() {
        return Outcome::Fail("the fake AI service gives no believable answer".into());
    }
    Outcome::Pass("a probe is a note, real use is urgent, repeats are quiet, and the fake answers like the real thing".into())
}

/// Sends one practice alert if a channel is set up.
pub fn alert_channel() -> Outcome {
    let text = std::fs::read_to_string(crate::ui::settings::FILE).unwrap_or_default();
    let s = crate::ui::settings::Settings::parse(&text);
    if s.channel.is_empty() || s.channel == "none" {
        return Outcome::Skip("no alert channel is set up (Settings, Alerts)".into());
    }
    let host = std::fs::read_to_string("/etc/hostname").unwrap_or_default();
    let alert = crate::alerts::Alert {
        title: "Practice drill".into(),
        body: "This is a practice alert from guard drill. Nothing is wrong.".into(),
    };
    match crate::alerts::send(&s, host.trim(), &alert) {
        Ok(()) => Outcome::Pass("a practice alert was delivered; check your phone or inbox".into()),
        Err(e) => Outcome::Fail(e),
    }
}

/// Plain-text report; the second value is true when nothing failed.
#[must_use]
pub fn render(steps: &[(&str, Outcome)]) -> (String, bool) {
    let mut s = String::from("Practice attacks (harmless, nothing real is touched)\n");
    let mut ok = true;
    for (name, o) in steps {
        let (tag, msg) = match o {
            Outcome::Pass(m) => ("PASS", m),
            Outcome::Fail(m) => {
                ok = false;
                ("FAIL", m)
            }
            Outcome::Skip(m) => ("skip", m),
        };
        s.push_str(&format!("  {tag}  {name}: {msg}\n"));
    }
    s.push_str(if ok {
        "\nEverything that was tried works.\n"
    } else {
        "\nSomething did not work. Do not rely on that protection until it does.\n"
    });
    s.push_str("Skipped steps were not tried, so they prove nothing.\n");
    (s, ok)
}

/// `sudo guard drill`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(args.is_empty(), "usage: guard drill");
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let steps = [
        ("Decoy files", decoy_files(Path::new("/var/lib/guard"))),
        ("Fake AI service", fake_ai()),
        ("Alert channel", alert_channel()),
    ];
    let (text, ok) = render(&steps);
    print!("{text}");
    record(Path::new(LAST), &steps, now_secs());
    Ok(u8::from(!ok))
}

/// Where the last practice attack's result is kept (root-only; first line the unix time, then `<step>=<pass|fail|skip>`).
pub const LAST: &str = "/var/lib/guard/drill.last";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Saves which steps passed, failed or were not tried, replacing the previous result.
pub fn record(file: &Path, steps: &[(&str, Outcome)], now: u64) {
    use std::os::unix::fs::OpenOptionsExt;
    let mut text = format!("{now}\n");
    for (name, o) in steps {
        let word = match o {
            Outcome::Pass(_) => "pass",
            Outcome::Fail(_) => "fail",
            Outcome::Skip(_) => "skip",
        };
        text.push_str(&format!("{}={word}\n", name.replace(['=', '\n'], " ")));
    }
    if let Some(dir) = file.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tmp = file.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let wrote = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| std::io::Write::write_all(&mut f, text.as_bytes()));
    if wrote.is_ok() {
        let _ = std::fs::rename(&tmp, file);
    }
}

/// The last result: when it ran and each step's word. `None` if no practice attack was ever run.
#[must_use]
pub fn last(file: &Path) -> Option<(u64, Vec<(String, String)>)> {
    let text = std::fs::read_to_string(file).ok()?;
    let mut lines = text.lines();
    let when: u64 = lines.next()?.trim().parse().ok()?;
    let steps = lines
        .filter_map(|l| l.split_once('='))
        .map(|(a, b)| (crate::sanitize::clean(a), crate::sanitize::clean(b)))
        .collect();
    Some((when, steps))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoy_drill_passes_and_cleans_up() {
        let base = std::env::temp_dir().join(format!("guard-drill-test-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let o = decoy_files(&base);
        assert!(matches!(o, Outcome::Pass(_)), "{o:?}");
        assert_eq!(
            std::fs::read_dir(&base).unwrap().count(),
            0,
            "scratch folder left behind"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn fake_ai_drill_passes() {
        assert!(matches!(fake_ai(), Outcome::Pass(_)));
    }

    #[test]
    fn the_last_result_is_saved_and_read_back() {
        let base = std::env::temp_dir().join(format!("guard-drill-last-{}", std::process::id()));
        let file = base.join("drill.last");
        assert!(last(&file).is_none());
        record(
            &file,
            &[
                ("Decoy files", Outcome::Pass("ok".into())),
                ("Alert channel", Outcome::Skip("off".into())),
            ],
            1000,
        );
        let (t, steps) = last(&file).unwrap();
        assert_eq!(t, 1000);
        assert_eq!(
            steps,
            vec![
                ("Decoy files".to_owned(), "pass".to_owned()),
                ("Alert channel".to_owned(), "skip".to_owned())
            ]
        );
        record(&file, &[("Decoy files", Outcome::Fail("x".into()))], 2000);
        assert_eq!(last(&file).unwrap().1[0].1, "fail");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_failed_step_is_loud_and_a_skip_proves_nothing() {
        let (t, ok) = render(&[
            ("A", Outcome::Pass("fine".into())),
            ("B", Outcome::Skip("off".into())),
        ]);
        assert!(ok && t.contains("skip") && t.contains("prove nothing"));
        let (t, ok) = render(&[("A", Outcome::Fail("broke".into()))]);
        assert!(!ok && t.contains("FAIL") && t.contains("Do not rely"));
    }
}

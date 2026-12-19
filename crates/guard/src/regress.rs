//! Two quiet extras for `guard watch`: tell the owner when a protection that was working stops working,
//! and send a short summary once a week. Both come from a normal check; nothing new is read from the server.

use std::path::Path;

use crate::alerts::Alert;
use crate::check::{CheckOptions, CheckReport, kev_options, run_check_on_root};
use crate::finding::Status;

/// Our own baseline (separate from the one `guard changes` keeps).
pub const BASE: &str = "/var/lib/guard/regress-base.json";
/// `<last check> <last weekly summary>` as unix seconds.
pub const STATE: &str = "/var/lib/guard/regress.state";
const CHECK_EVERY: u64 = 6 * 3600;
const DIGEST_EVERY: u64 = 7 * 86_400;

/// Findings that passed before and fail now, as `(id, title)`.
#[must_use]
pub fn newly_failing(before: &CheckReport, now: &CheckReport) -> Vec<(String, String)> {
    now.findings
        .iter()
        .filter(|n| n.status == Status::Fail)
        .filter(|n| {
            before
                .findings
                .iter()
                .any(|b| b.id == n.id && b.status == Status::Pass)
        })
        .map(|n| (n.id.clone(), n.title.clone()))
        .collect()
}

/// The weekly summary text.
#[must_use]
pub fn digest_text(r: &CheckReport) -> String {
    let fail: Vec<&str> = r
        .findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .map(|f| f.title.as_str())
        .collect();
    let mut s = format!(
        "Score {}/100. {} thing(s) to fix.",
        r.score.value, r.things_to_fix
    );
    if !fail.is_empty() {
        s.push_str(&format!(
            " First: {}.",
            fail.iter().take(3).copied().collect::<Vec<_>>().join("; ")
        ));
    }
    s
}

fn read_state() -> (u64, u64) {
    let t = std::fs::read_to_string(STATE).unwrap_or_default();
    let mut it = t.split_whitespace().filter_map(|x| x.parse().ok());
    (it.next().unwrap_or(0), it.next().unwrap_or(0))
}

fn write(path: &str, text: &str) {
    use std::os::unix::fs::OpenOptionsExt;
    let p = Path::new(path);
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let tmp = p.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    if std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| std::io::Write::write_all(&mut f, text.as_bytes()))
        .is_ok()
    {
        let _ = std::fs::rename(&tmp, p);
    }
}

/// Which alerts are due now. `regress_on` and `digest_on` say which the owner chose. Runs a check at most every six hours.
#[must_use]
pub fn due(now: u64, regress_on: bool, digest_on: bool) -> Vec<Alert> {
    if !regress_on && !digest_on {
        return Vec::new();
    }
    let (last_check, last_digest) = read_state();
    if now.saturating_sub(last_check) < CHECK_EVERY {
        return Vec::new();
    }
    let options = CheckOptions {
        kev: kev_options(None, None, false, false, None),
        breakin: false,
    };
    let Ok(report) = run_check_on_root(Path::new("/"), &options) else {
        return Vec::new();
    };
    let before: Option<CheckReport> = std::fs::read(BASE)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let mut out = Vec::new();
    if regress_on {
        if let Some(b) = &before {
            let bad = newly_failing(b, &report);
            if !bad.is_empty() {
                let list: Vec<String> = bad.iter().take(5).map(|(_, t)| t.clone()).collect();
                out.push(Alert {
                    title: "A protection stopped working".into(),
                    body: list.join(" | "),
                });
            }
        }
    }
    let mut digest_sent = last_digest;
    if digest_on && now.saturating_sub(last_digest) >= DIGEST_EVERY {
        out.push(Alert {
            title: "Weekly server summary".into(),
            body: digest_text(&report),
        });
        digest_sent = now;
    }
    if let Ok(j) = serde_json::to_string(&report) {
        write(BASE, &j);
    }
    write(STATE, &format!("{now} {digest_sent}\n"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Actor, GuardFinding, SeverityJson};
    use crate::label::Label;

    fn f(id: &str, status: Status) -> GuardFinding {
        GuardFinding {
            id: id.into(),
            status,
            severity: SeverityJson::High,
            label: Label::Must,
            title: format!("title {id}"),
            explanation: String::new(),
            fix_id: None,
            next_step: Actor::Owner,
            detail: None,
        }
    }

    fn report(list: Vec<GuardFinding>) -> CheckReport {
        let things =
            u32::try_from(list.iter().filter(|x| x.status == Status::Fail).count()).unwrap_or(0);
        CheckReport {
            tool: "guard".into(),
            schema: 1,
            score: crate::score::score_of(&list),
            findings: list,
            things_to_fix: things,
            notices: vec![],
            breakin: None,
        }
    }

    #[test]
    fn only_a_pass_that_turned_into_a_fail_counts() {
        let before = report(vec![
            f("A", Status::Pass),
            f("B", Status::Fail),
            f("C", Status::Pass),
            f("D", Status::Skip),
        ]);
        let now = report(vec![
            f("A", Status::Fail),
            f("B", Status::Fail),
            f("C", Status::Pass),
            f("D", Status::Fail),
            f("E", Status::Fail),
        ]);
        assert_eq!(
            newly_failing(&before, &now),
            vec![("A".to_owned(), "title A".to_owned())]
        );
    }

    #[test]
    fn the_summary_names_the_first_problems() {
        let t = digest_text(&report(vec![f("A", Status::Fail), f("B", Status::Pass)]));
        assert!(
            t.contains("1 thing(s) to fix") && t.contains("title A"),
            "{t}"
        );
    }
}

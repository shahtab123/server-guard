//! Scheduled reports: a daily and a weekly summary sent through the alert channel the owner chose.
//!
//! A report says what changed since the last one of its kind: the score, new and fixed problems, new or closed
//! ports, new known flaws, changed watched files and failed logins. Each kind keeps its own small snapshot in
//! `/var/lib/guard/digest`, so the daily report compares with yesterday and the weekly one with last week.
//! Nothing is sent unless the owner ticked the event in Settings and chose a channel. `preview` shows the text
//! without sending or saving anything.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::alerts::Alert;
use crate::check::{CheckOptions, CheckReport, kev_options, run_check_on_root};
use crate::finding::Status;

const DIR: &str = "/var/lib/guard/digest";
const DAY: u64 = 86_400;

/// What the server looked like when a report was made.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snap {
    pub time: u64,
    pub score: u32,
    pub fails: Vec<String>,
    pub ports: Vec<String>,
    pub cves: Vec<String>,
    pub fixable: usize,
    pub fim_changes: Option<usize>,
    pub failed_logins: usize,
}

/// Listening ports from `ss -tuln` text, like `tcp/22`.
#[must_use]
pub fn parse_ports(text: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 5 || !(f[0] == "tcp" || f[0] == "udp") {
            continue;
        }
        if f[1] != "LISTEN" && f[1] != "UNCONN" {
            continue;
        }
        if let Some(p) = f[4].rsplit(':').next().filter(|p| p.parse::<u16>().is_ok()) {
            set.insert(format!("{}/{p}", f[0]));
        }
    }
    set.into_iter().collect()
}

/// How many failed SSH logins the login log shows.
#[must_use]
pub fn failed_count(log: &str) -> usize {
    log.lines()
        .filter(|l| l.contains("Failed password") || l.contains("Invalid user"))
        .count()
}

fn list_diff(before: &[String], now: &[String]) -> (Vec<String>, Vec<String>) {
    let added = now
        .iter()
        .filter(|x| !before.contains(x))
        .cloned()
        .collect();
    let gone = before
        .iter()
        .filter(|x| !now.contains(x))
        .cloned()
        .collect();
    (added, gone)
}

fn few(v: &[String], n: usize) -> String {
    let mut s = v.iter().take(n).cloned().collect::<Vec<_>>().join(", ");
    if v.len() > n {
        s.push_str(&format!(" and {} more", v.len() - n));
    }
    s
}

/// The report text. `prev` is the snapshot of the last report of this kind, if any.
#[must_use]
pub fn compose(prev: Option<&Snap>, now: &Snap, weekly: bool) -> String {
    let since = if weekly { "last week" } else { "yesterday" };
    let mut l: Vec<String> = Vec::new();
    match prev {
        Some(p) if p.score != now.score => l.push(format!(
            "Score {}/100, {} since {since} ({}).",
            now.score,
            if now.score > p.score { "up" } else { "down" },
            p.score
        )),
        Some(_) => l.push(format!("Score {}/100, the same as {since}.", now.score)),
        None => l.push(format!(
            "Score {}/100. This is the first report, so nothing is compared yet.",
            now.score
        )),
    }
    if now.fails.is_empty() {
        l.push("Nothing is left to fix.".into());
    } else {
        l.push(format!(
            "{} thing(s) still to fix: {}.",
            now.fails.len(),
            few(&now.fails, 3)
        ));
    }
    if let Some(p) = prev {
        let (new_fail, fixed) = list_diff(&p.fails, &now.fails);
        if !new_fail.is_empty() {
            l.push(format!("New problems: {}.", few(&new_fail, 5)));
        }
        if !fixed.is_empty() {
            l.push(format!("Fixed: {}.", few(&fixed, 5)));
        }
        let (new_ports, closed) = list_diff(&p.ports, &now.ports);
        if !new_ports.is_empty() {
            l.push(format!("New open ports: {}.", few(&new_ports, 8)));
        }
        if !closed.is_empty() {
            l.push(format!("Ports no longer open: {}.", few(&closed, 8)));
        }
        if new_ports.is_empty() && closed.is_empty() {
            l.push(format!("Open ports unchanged ({}).", now.ports.len()));
        }
        let (new_cves, _) = list_diff(&p.cves, &now.cves);
        if !now.cves.is_empty() || !p.cves.is_empty() {
            l.push(format!(
                "Known flaws: {} ({} fixable by updates), {} new.",
                now.cves.len(),
                now.fixable,
                new_cves.len()
            ));
        }
        let new_logins = if now.failed_logins >= p.failed_logins {
            now.failed_logins - p.failed_logins
        } else {
            now.failed_logins
        };
        l.push(format!("Failed SSH logins since {since}: {new_logins}."));
    } else {
        l.push(format!(
            "Open ports now: {}.",
            if now.ports.is_empty() {
                "none".into()
            } else {
                few(&now.ports, 8)
            }
        ));
        if !now.cves.is_empty() {
            l.push(format!(
                "Known flaws: {} ({} fixable by updates).",
                now.cves.len(),
                now.fixable
            ));
        }
        l.push(format!(
            "Failed SSH logins in the log: {}.",
            now.failed_logins
        ));
    }
    match now.fim_changes {
        Some(0) => l.push("File watch: no watched file changed.".into()),
        Some(n) => l.push(format!("File watch: {n} watched file(s) differ from the normal state. Open the File watch page.")),
        None => {}
    }
    l.join(" ")
}

fn fresh_snap(report: &CheckReport) -> Snap {
    let ports = parse_ports(&crate::panic::capture("ss", &["-tuln"], 20));
    let (cves, fixable) = crate::cves::last().map_or((Vec::new(), 0), |r| {
        let mut ids: Vec<String> = r.flaws.iter().map(|f| f.cve.clone()).collect();
        ids.sort();
        ids.dedup();
        let fix = r.flaws.iter().filter(|f| f.patch != "none").count();
        (ids, fix)
    });
    Snap {
        time: now_secs(),
        score: report.score.value,
        fails: report
            .findings
            .iter()
            .filter(|f| f.status == Status::Fail)
            .map(|f| f.title.clone())
            .collect(),
        ports,
        cves,
        fixable,
        fim_changes: crate::fim::last().map(|r| r.changes.len()),
        failed_logins: failed_count(&crate::incident::auth_text()),
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn snap_path(weekly: bool) -> String {
    format!(
        "{DIR}/snap-{}.json",
        if weekly { "weekly" } else { "daily" }
    )
}

fn load(weekly: bool) -> Option<Snap> {
    std::fs::read(snap_path(weekly))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
}

fn save(weekly: bool, s: &Snap) {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let _ = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(DIR);
    let Ok(j) = serde_json::to_string(s) else {
        return;
    };
    let p = snap_path(weekly);
    let tmp = format!("{p}.tmp");
    let _ = std::fs::remove_file(&tmp);
    if std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| std::io::Write::write_all(&mut f, j.as_bytes()))
        .is_ok()
    {
        let _ = std::fs::rename(&tmp, &p);
    }
}

fn check_now() -> anyhow::Result<CheckReport> {
    let options = CheckOptions {
        kev: kev_options(None, None, false, false, None),
        breakin: false,
    };
    run_check_on_root(Path::new("/"), &options)
}

/// Text of the report as it would be sent now. Saves nothing.
pub fn preview(weekly: bool) -> anyhow::Result<String> {
    let report = check_now()?;
    Ok(compose(load(weekly).as_ref(), &fresh_snap(&report), weekly))
}

/// Reports that are due: sends nothing itself, saves the snapshot for each report it returns.
#[must_use]
pub fn due(daily_on: bool, weekly_on: bool) -> Vec<Alert> {
    let now = now_secs();
    let want = |weekly: bool, on: bool| {
        on && load(weekly)
            .is_none_or(|s| now.saturating_sub(s.time) >= if weekly { 7 * DAY } else { DAY })
    };
    let (d, w) = (want(false, daily_on), want(true, weekly_on));
    if !d && !w {
        return Vec::new();
    }
    let Ok(report) = check_now() else {
        return Vec::new();
    };
    let snap = fresh_snap(&report);
    let mut out = Vec::new();
    for (weekly, go, title) in [
        (false, d, "Daily server report"),
        (true, w, "Weekly server report"),
    ] {
        if go {
            out.push(Alert {
                title: title.into(),
                body: compose(load(weekly).as_ref(), &snap, weekly),
            });
            save(weekly, &snap);
        }
    }
    out
}

/// `sudo guard digest preview|send daily|weekly`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["preview", k @ ("daily" | "weekly")] => {
            println!("{}", preview(*k == "weekly")?);
            Ok(0)
        }
        ["send", k @ ("daily" | "weekly")] => {
            let weekly = *k == "weekly";
            let cfg = crate::ui::settings::Settings::parse(
                &std::fs::read_to_string(crate::ui::settings::FILE).unwrap_or_default(),
            );
            if cfg.channel == "none" {
                anyhow::bail!("No alert channel is chosen. Choose one under Settings first.");
            }
            let report = check_now()?;
            let snap = fresh_snap(&report);
            let alert = Alert {
                title: if weekly {
                    "Weekly server report"
                } else {
                    "Daily server report"
                }
                .into(),
                body: compose(load(weekly).as_ref(), &snap, weekly),
            };
            let host = crate::ui::sysinfo::read().host;
            crate::alerts::send(&cfg, &host, &alert).map_err(|e| anyhow::anyhow!(e))?;
            save(weekly, &snap);
            println!("Sent: {}", alert.body);
            Ok(0)
        }
        _ => anyhow::bail!("usage: guard digest preview|send daily|weekly"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(score: u32, fails: &[&str], ports: &[&str], cves: &[&str], logins: usize) -> Snap {
        Snap {
            time: 1,
            score,
            fails: fails.iter().map(|s| (*s).to_owned()).collect(),
            ports: ports.iter().map(|s| (*s).to_owned()).collect(),
            cves: cves.iter().map(|s| (*s).to_owned()).collect(),
            fixable: 1,
            fim_changes: Some(2),
            failed_logins: logins,
        }
    }

    #[test]
    fn ports_come_from_ss_text() {
        let t = "Netid State Recv-Q Send-Q Local Peer\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 128 [::]:22 [::]:*\nudp UNCONN 0 0 127.0.0.53:53 0.0.0.0:*\ntcp ESTAB 0 0 1.2.3.4:22 5.6.7.8:9\n";
        assert_eq!(parse_ports(t), vec!["tcp/22", "udp/53"]);
    }

    #[test]
    fn a_report_names_what_changed_since_the_last_one() {
        let p = snap(70, &["Root login"], &["tcp/22"], &["CVE-1"], 100);
        let n = snap(
            80,
            &["Firewall off"],
            &["tcp/22", "tcp/8080"],
            &["CVE-1", "CVE-2"],
            130,
        );
        let t = compose(Some(&p), &n, false);
        for want in [
            "up since yesterday (70)",
            "New problems: Firewall off",
            "Fixed: Root login",
            "New open ports: tcp/8080",
            "2 (1 fixable by updates), 1 new",
            "Failed SSH logins since yesterday: 30",
            "2 watched file(s) differ",
        ] {
            assert!(t.contains(want), "{want} in {t}");
        }
    }

    #[test]
    fn the_first_report_says_it_compares_nothing_and_a_rotated_log_does_not_underflow() {
        let n = snap(90, &[], &["tcp/22"], &[], 5);
        let t = compose(None, &n, true);
        assert!(
            t.contains("first report")
                && t.contains("Nothing is left to fix")
                && t.contains("in the log: 5")
        );
        let p = snap(90, &[], &["tcp/22"], &[], 500);
        assert!(compose(Some(&p), &n, true).contains("since last week: 5"));
        assert_eq!(
            failed_count("Failed password for x\nInvalid user y\nAccepted z\n"),
            2
        );
    }
}

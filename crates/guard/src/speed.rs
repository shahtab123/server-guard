//! Machine-speed alarm: one service account (web user, database user, and so on) starting many
//! shell or download commands in a few minutes. A person types a command every 20 seconds or so;
//! an AI tool or script in a stolen account does it every second or two.
//!
//! Detection only: Guard watches and alerts. It never touches the owner's own login (accounts
//! with a real login shell are not counted) and never stops anything.
//!
//! Limit: this samples `/proc` about once a second, so a command that starts and ends between two
//! samples is not counted. A burst of many commands is still seen; the count is a lower bound.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::webshell::{self, Finding, Proc, Shown};

/// Adjustable limit file: `<count> <minutes>`.
pub const LIMIT_FILE: &str = "/etc/guard/speed-limit";
/// Recent alarms.
pub const FINDINGS: &str = "/var/lib/guard/speed-findings";
/// Commands counted.
const WATCHED: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ash", "ksh", "csh", "tcsh", "curl", "wget", "nc", "ncat",
    "netcat", "socat",
];
/// Accounts that count as web users even if they have a login shell.
const WEB_NAMES: &[&str] = &[
    "www-data", "www", "nginx", "apache", "http", "httpd", "caddy",
];
/// After an alarm for an account, stay quiet this long.
const QUIET_SECS: u64 = 600;

/// The alarm limit: this many commands within this many minutes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limit {
    /// Commands.
    pub count: usize,
    /// Minutes.
    pub minutes: u64,
}

impl Default for Limit {
    fn default() -> Self {
        Self {
            count: 10,
            minutes: 5,
        }
    }
}

impl Limit {
    /// Accepts 3 to 200 commands in 1 to 60 minutes.
    pub fn new(count: usize, minutes: u64) -> Result<Self, String> {
        if !(3..=200).contains(&count) || !(1..=60).contains(&minutes) {
            return Err("Use 3 to 200 commands in 1 to 60 minutes.".into());
        }
        Ok(Self { count, minutes })
    }

    /// Reads file text; anything odd gives the default.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let mut it = text.split_whitespace();
        let (Some(c), Some(m)) = (
            it.next().and_then(|v| v.parse().ok()),
            it.next().and_then(|v| v.parse().ok()),
        ) else {
            return Self::default();
        };
        Self::new(c, m).unwrap_or_default()
    }
}

/// Accounts to count: not root, and either a web user or one that cannot log in.
#[must_use]
pub fn service_accounts(passwd: &str) -> BTreeMap<u32, String> {
    let mut out = BTreeMap::new();
    for l in passwd.lines() {
        let f: Vec<&str> = l.split(':').collect();
        let (Some(name), Some(uid), Some(shell)) = (
            f.first(),
            f.get(2).and_then(|u| u.parse::<u32>().ok()),
            f.get(6),
        ) else {
            continue;
        };
        if uid == 0 {
            continue;
        }
        let no_login = shell.is_empty() || shell.ends_with("/nologin") || shell.ends_with("/false");
        if no_login || WEB_NAMES.contains(name) {
            out.insert(uid, (*name).to_owned());
        }
    }
    out
}

/// One alarm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Burst {
    /// Account name.
    pub account: String,
    /// Commands counted.
    pub count: usize,
    /// A few of the commands.
    pub examples: Vec<String>,
}

/// Counts new commands per account across samples.
#[derive(Debug, Default)]
pub struct Counter {
    primed: bool,
    seen: BTreeSet<(u32, u64)>,
    hits: BTreeMap<u32, VecDeque<(u64, String)>>,
    quiet_until: BTreeMap<u32, u64>,
}

impl Counter {
    /// Feeds one look at the running processes. The first look only learns what is already running.
    pub fn sample(
        &mut self,
        now: u64,
        procs: &[Proc],
        accounts: &BTreeMap<u32, String>,
        limit: Limit,
    ) -> Vec<Burst> {
        let live: BTreeSet<(u32, u64)> = procs.iter().map(|p| (p.pid, p.start)).collect();
        let first = !self.primed;
        let mut out = Vec::new();
        if !first {
            for p in procs {
                if !WATCHED.contains(&p.comm.as_str())
                    || self.seen.contains(&(p.pid, p.start))
                    || !accounts.contains_key(&p.uid)
                {
                    continue;
                }
                self.hits
                    .entry(p.uid)
                    .or_default()
                    .push_back((now, p.cmd.clone()));
            }
        }
        self.primed = true;
        self.seen = live;
        let window = limit.minutes * 60;
        for (uid, q) in &mut self.hits {
            while q
                .front()
                .is_some_and(|(t, _)| now.saturating_sub(*t) > window)
            {
                q.pop_front();
            }
            if q.len() >= limit.count && now >= self.quiet_until.get(uid).copied().unwrap_or(0) {
                out.push(Burst {
                    account: accounts
                        .get(uid)
                        .cloned()
                        .unwrap_or_else(|| format!("id {uid}")),
                    count: q.len(),
                    examples: q.iter().rev().take(3).map(|(_, c)| c.clone()).collect(),
                });
                self.quiet_until.insert(*uid, now + QUIET_SECS);
                q.clear();
            }
        }
        self.hits.retain(|_, q| !q.is_empty());
        out
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The alarm as a finding and a phone alert text.
#[must_use]
pub fn describe(b: &Burst, limit: Limit) -> Finding {
    let ex: Vec<String> = b
        .examples
        .iter()
        .map(|e| crate::sanitize::clean(e))
        .collect();
    Finding {
        kind: "speed".into(),
        target: format!("account {}: {}", b.account, ex.join(" | ")),
        reason: format!(
            "{} shell or download commands within {} minutes (limit {}); a person does not type this fast",
            b.count, limit.minutes, limit.count
        ),
        urgent: true,
    }
}

/// Background thread: samples about once a second for as long as the watcher runs.
pub fn supervise() {
    let _ = std::thread::Builder::new().name("speed".into()).spawn(|| {
        let mut counter = Counter::default();
        let mut accounts = BTreeMap::new();
        let mut limit = Limit::default();
        let mut tick = 0u64;
        loop {
            if tick.is_multiple_of(30) {
                accounts =
                    service_accounts(&std::fs::read_to_string("/etc/passwd").unwrap_or_default());
                limit = Limit::parse(&std::fs::read_to_string(LIMIT_FILE).unwrap_or_default());
            }
            tick += 1;
            let procs = webshell::read_procs(Path::new("/proc"));
            for b in counter.sample(now_secs(), &procs, &accounts, limit) {
                let f = describe(&b, limit);
                webshell::record(std::slice::from_ref(&f), Path::new(FINDINGS));
                crate::watch::send_event_alert(
                    "speed",
                    "Machine-speed activity",
                    &format!("{}: {}", f.target, f.reason),
                );
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    });
}

/// What Settings and Monitor show.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Status {
    /// The limit now in force.
    pub count: usize,
    /// Minutes.
    pub minutes: u64,
    /// Recent alarms, newest first.
    pub findings: Vec<Shown>,
}

/// Reads the state from disk.
#[must_use]
pub fn status() -> Status {
    let l = Limit::parse(&std::fs::read_to_string(LIMIT_FILE).unwrap_or_default());
    Status {
        count: l.count,
        minutes: l.minutes,
        findings: webshell::overview(Path::new(FINDINGS), Path::new("/nonexistent"), &[]).findings,
    }
}

/// `guard speed status | set <count> <minutes> | reset`. Needs root.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["status"] => {
            println!("{}", serde_json::to_string(&status())?);
            Ok(0)
        }
        ["set", c, m] => {
            let limit = match (c.parse::<usize>(), m.parse::<u64>()) {
                (Ok(c), Ok(m)) => Limit::new(c, m),
                _ => Err("Use whole numbers.".into()),
            };
            match limit {
                Ok(l) => {
                    std::fs::create_dir_all("/etc/guard")?;
                    std::fs::write(LIMIT_FILE, format!("{} {}\n", l.count, l.minutes))?;
                    println!(
                        "The alarm now fires at {} commands in {} minutes.",
                        l.count, l.minutes
                    );
                    Ok(0)
                }
                Err(e) => {
                    println!("{e}");
                    Ok(1)
                }
            }
        }
        ["reset"] => {
            let _ = std::fs::remove_file(LIMIT_FILE);
            println!("Back to 10 commands in 5 minutes.");
            Ok(0)
        }
        _ => anyhow::bail!("usage: guard speed status | set <count> <minutes> | reset"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: u32, comm: &str, uid: u32) -> Proc {
        Proc {
            pid,
            ppid: 1,
            comm: comm.into(),
            uid,
            tty: 0,
            start: 1,
            cmd: format!("{comm} -x {pid}"),
        }
    }
    fn accounts() -> BTreeMap<u32, String> {
        service_accounts(
            "root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/bash\npostgres:x:110:110::/var/lib/postgresql:/bin/bash\nnobody:x:65534:65534::/:/usr/sbin/nologin\n",
        )
    }

    #[test]
    fn counts_only_service_accounts_not_the_owner_or_root() {
        let a = accounts();
        assert!(a.contains_key(&33) && a.contains_key(&65534));
        assert!(
            !a.contains_key(&0) && !a.contains_key(&1000) && !a.contains_key(&110),
            "root, a login user and a bash database user are not counted"
        );
    }

    #[test]
    fn a_fast_burst_raises_one_alarm_and_then_stays_quiet() {
        let l = Limit {
            count: 10,
            minutes: 5,
        };
        let mut c = Counter::default();
        assert!(
            c.sample(1000, &[], &accounts(), l).is_empty(),
            "first look only learns"
        );
        let mut raised = Vec::new();
        for i in 0..12u32 {
            raised.extend(c.sample(
                1001 + u64::from(i),
                &[p(100 + i, if i % 2 == 0 { "curl" } else { "sh" }, 33)],
                &accounts(),
                l,
            ));
        }
        assert_eq!(raised.len(), 1);
        assert_eq!(raised[0].account, "www-data");
        assert!(raised[0].count >= 10 && raised[0].examples.len() == 3);
        let again: Vec<Burst> = (0..12u32)
            .flat_map(|i| {
                c.sample(
                    1100 + u64::from(i),
                    &[p(200 + i, "curl", 33)],
                    &accounts(),
                    l,
                )
            })
            .collect();
        assert!(again.is_empty(), "quiet for ten minutes after an alarm");
        let later: Vec<Burst> = (0..12u32)
            .flat_map(|i| {
                c.sample(
                    2000 + u64::from(i),
                    &[p(300 + i, "curl", 33)],
                    &accounts(),
                    l,
                )
            })
            .collect();
        assert_eq!(later.len(), 1, "fires again after the quiet time");
    }

    #[test]
    fn slow_commands_and_other_accounts_do_not_alarm() {
        let l = Limit {
            count: 10,
            minutes: 5,
        };
        let mut c = Counter::default();
        c.sample(0, &[], &accounts(), l);
        // One command every 40 seconds from the web user: never 10 inside 5 minutes.
        let slow: Vec<Burst> = (0..30u32)
            .flat_map(|i| c.sample(u64::from(i) * 40, &[p(10 + i, "curl", 33)], &accounts(), l))
            .collect();
        assert!(slow.is_empty());
        // Many fast commands from the owner and root.
        let mut c2 = Counter::default();
        c2.sample(0, &[], &accounts(), l);
        let own: Vec<Burst> = (0..30u32)
            .flat_map(|i| {
                c2.sample(
                    1 + u64::from(i),
                    &[
                        p(10 + i, "bash", 1000),
                        p(500 + i, "curl", 0),
                        p(900 + i, "ls", 33),
                    ],
                    &accounts(),
                    l,
                )
            })
            .collect();
        assert!(own.is_empty(), "owner, root and other commands are ignored");
    }

    #[test]
    fn one_long_running_process_is_counted_once() {
        let l = Limit {
            count: 3,
            minutes: 5,
        };
        let mut c = Counter::default();
        c.sample(0, &[], &accounts(), l);
        let same = p(7, "bash", 33);
        let r: Vec<Burst> = (1..20u64)
            .flat_map(|t| c.sample(t, std::slice::from_ref(&same), &accounts(), l))
            .collect();
        assert!(r.is_empty());
    }

    #[test]
    fn limit_is_checked_and_survives_junk() {
        assert!(
            Limit::new(2, 5).is_err()
                && Limit::new(10, 0).is_err()
                && Limit::new(10, 61).is_err()
                && Limit::new(201, 5).is_err()
        );
        assert_eq!(
            Limit::parse("20 10\n"),
            Limit {
                count: 20,
                minutes: 10
            }
        );
        assert_eq!(Limit::parse("nonsense"), Limit::default());
        assert_eq!(Limit::parse("1 1"), Limit::default());
    }
}

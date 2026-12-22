//! Compliance profiles: pick the kind of server you run and see which of its controls pass, which fail and how
//! to fix each failure. Built on the same checks as `guard check`, nothing new is read from the server.
//!
//! The profiles are Guard's own selection of checks. The baseline is inspired by the ideas in the CIS
//! Benchmarks, but it is NOT the CIS Benchmark and Guard makes no claim of CIS compliance or certification.
//! Controls that Guard could not check (the check does not apply here or could not finish) are listed as
//! "not checked" and never counted as passed.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::check::{CheckOptions, CheckReport, kev_options, run_check_on_root};
use crate::finding::Status;

/// One selectable profile.
pub struct Profile {
    pub id: &'static str,
    pub name: &'static str,
    pub about: &'static str,
    /// Finding ids that make up the profile.
    pub controls: &'static [&'static str],
}

/// The profiles, in the order shown.
pub const PROFILES: &[Profile] = &[
    Profile {
        id: "baseline",
        name: "Baseline (CIS-inspired)",
        about: "Sensible hardening for any Linux server: logins, SSH, firewall, updates, logs and kernel settings. Inspired by common benchmark ideas; not the CIS Benchmark.",
        controls: &[
            "ACCT-001",
            "ACCT-003",
            "SSH-001",
            "SSH-002",
            "SSH-003",
            "SSH-004",
            "SSH-005",
            "SSH-006",
            "SSH-007",
            "SSH-008",
            "FW-001",
            "FW-003",
            "KRN-001",
            "KRN-002",
            "KRN-003",
            "KRN-004",
            "KRN-005",
            "NET-001",
            "NET-002",
            "NET-003",
            "NET-004",
            "NET-005",
            "UPD-001",
            "UPD-003",
            "OS-001",
            "LOG-001",
            "TIME-001",
            "PERS-001",
            "FILE-001",
            "FILE-002",
            "CRON-001",
            "SVC-001",
            "EXP-SECRET-001",
        ],
    },
    Profile {
        id: "web",
        name: "Web server",
        about: "A server that hosts websites: the web server settings, no private files in web folders, no admin panels open, and the basics of login and updates.",
        controls: &[
            "WEB-001",
            "WEB-002",
            "WEB-003",
            "EXP-WEB-001",
            "EXP-ADMIN-001",
            "EXP-SECRET-001",
            "FW-001",
            "FW-003",
            "SSH-001",
            "SSH-002",
            "UPD-001",
            "UPD-003",
            "OS-001",
            "LOG-001",
            "FILE-001",
            "FILE-002",
            "EXP-KEV-001",
        ],
    },
    Profile {
        id: "database",
        name: "Database server",
        about: "A server that holds data: databases and admin tools unreachable from outside, strong login rules, safe file rights and logs.",
        controls: &[
            "EXP-DB-001",
            "EXP-ADMIN-001",
            "CONT-002",
            "FW-001",
            "FW-003",
            "SSH-001",
            "SSH-002",
            "SSH-003",
            "SSH-004",
            "ACCT-001",
            "ACCT-003",
            "EXP-SECRET-001",
            "FILE-002",
            "UPD-001",
            "UPD-003",
            "OS-001",
            "LOG-001",
            "TIME-001",
        ],
    },
    Profile {
        id: "production",
        name: "Production VPS",
        about: "The strictest set: everything in the baseline plus sudo and key rules, kernel protections, containers, a reachable-only-privately SSH and no pending restart.",
        controls: &[
            "ACCT-001",
            "ACCT-002",
            "ACCT-003",
            "ACCT-004",
            "SSH-001",
            "SSH-002",
            "SSH-003",
            "SSH-004",
            "SSH-005",
            "SSH-006",
            "SSH-007",
            "SSH-008",
            "SSH-009",
            "FW-001",
            "FW-002",
            "FW-003",
            "KRN-001",
            "KRN-002",
            "KRN-003",
            "KRN-004",
            "KRN-005",
            "KRN-006",
            "KRN-007",
            "KRN-008",
            "KRN-009",
            "KRN-010",
            "KRN-011",
            "NET-001",
            "NET-002",
            "NET-003",
            "NET-004",
            "NET-005",
            "NET-006",
            "NET-008",
            "UPD-001",
            "UPD-002",
            "UPD-003",
            "OS-001",
            "LOG-001",
            "TIME-001",
            "MAC-001",
            "PERS-001",
            "PERS-002",
            "FILE-001",
            "FILE-002",
            "CRON-001",
            "SVC-001",
            "EXP-SECRET-001",
            "EXP-KEV-001",
            "CONT-001",
            "CONT-002",
        ],
    },
    Profile {
        id: "development",
        name: "Development server",
        about: "A relaxed set for a machine you test on: no open databases or AI tools, no empty passwords, root login off and updates on.",
        controls: &[
            "ACCT-001",
            "ACCT-003",
            "SSH-001",
            "SSH-004",
            "FW-001",
            "EXP-DB-001",
            "EXP-AI-001",
            "EXP-ADMIN-001",
            "EXP-SECRET-001",
            "UPD-001",
            "SVC-001",
            "FILE-001",
        ],
    },
];

/// Looks a profile up by id.
#[must_use]
pub fn profile(id: &str) -> Option<&'static Profile> {
    PROFILES.iter().find(|p| p.id == id)
}

/// One control in a result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Control {
    pub id: String,
    pub title: String,
    /// `pass`, `fail` or `not checked`.
    pub status: String,
    /// Plain-words explanation from the check.
    pub why: String,
    /// What to do: the Guard fix to plan, or a sentence.
    pub fix: String,
}

/// The result of one profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Result {
    pub profile: String,
    pub name: String,
    pub passed: usize,
    pub failed: usize,
    pub not_checked: usize,
    pub controls: Vec<Control>,
}

fn fix_for(id: &str, fix_id: Option<&str>) -> String {
    if let Some(m) = crate::profile::PERSONAL_MODULES
        .iter()
        .find(|m| crate::profile::findings_cleared_by(m).contains(&id))
    {
        return format!(
            "Plan it with: guard plan --module {m} (then apply it from the Fixes page)"
        );
    }
    match fix_id {
        Some(f) => format!("Guard fix: {f}. See the Fixes page."),
        None => "No automatic fix. Follow the explanation.".to_owned(),
    }
}

/// Builds the result for `profile` from a check report. Controls whose check does not exist in this report are
/// "not checked". Failed controls come first.
#[must_use]
pub fn evaluate(p: &Profile, r: &CheckReport) -> Result {
    let mut controls: Vec<Control> = p
        .controls
        .iter()
        .map(|id| match r.findings.iter().find(|f| f.id == *id) {
            Some(f) => Control {
                id: (*id).to_owned(),
                title: f.title.clone(),
                status: match f.status {
                    Status::Pass => "pass",
                    Status::Fail => "fail",
                    _ => "not checked",
                }
                .to_owned(),
                why: f.explanation.clone(),
                fix: if f.status == Status::Fail {
                    fix_for(id, f.fix_id.as_deref())
                } else {
                    String::new()
                },
            },
            None => Control {
                id: (*id).to_owned(),
                title: (*id).to_owned(),
                status: "not checked".into(),
                why: "This check did not run on this server.".into(),
                fix: String::new(),
            },
        })
        .collect();
    let rank = |s: &str| match s {
        "fail" => 0,
        "not checked" => 1,
        _ => 2,
    };
    controls.sort_by_key(|c| rank(&c.status));
    let count = |s: &str| controls.iter().filter(|c| c.status == s).count();
    Result {
        profile: p.id.to_owned(),
        name: p.name.to_owned(),
        passed: count("pass"),
        failed: count("fail"),
        not_checked: count("not checked"),
        controls,
    }
}

/// Runs the checks and evaluates one profile.
pub fn run(id: &str) -> anyhow::Result<Result> {
    let p = profile(id).ok_or_else(|| anyhow::anyhow!("no such profile"))?;
    let options = CheckOptions {
        kev: kev_options(None, None, false, false, None),
        breakin: false,
    };
    let report = run_check_on_root(Path::new("/"), &options)?;
    Ok(evaluate(p, &report))
}

/// `sudo guard compliance list | run <profile> [--json]`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["list"] => {
            for p in PROFILES {
                println!("{}  {}", p.id, p.name);
            }
            Ok(0)
        }
        ["run", id, rest @ ..] if rest.iter().all(|x| *x == "--json") => {
            let r = run(id)?;
            if rest.contains(&"--json") {
                println!("{}", serde_json::to_string(&r)?);
            } else {
                println!(
                    "{}: {} pass, {} fail, {} not checked. This is not a CIS certification.",
                    r.name, r.passed, r.failed, r.not_checked
                );
                for c in r.controls.iter().filter(|c| c.status != "pass") {
                    println!("[{}] {}: {}\n    {}", c.status, c.id, c.title, c.fix);
                }
            }
            Ok(0)
        }
        _ => anyhow::bail!("usage: guard compliance list | run <profile> [--json]"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::CheckReport;

    #[test]
    fn every_profile_control_is_a_real_finding_id_and_ids_are_unique() {
        const KNOWN: &str = "ACCT-001 ACCT-002 ACCT-003 ACCT-004 ACCT-005 CONT-001 CONT-002 CRON-001 EXP-ADMIN-001 EXP-AI-001 EXP-DB-001 EXP-KEV-001 EXP-SECRET-001 EXP-WEB-001 FILE-001 FILE-002 FW-001 FW-002 FW-003 KRN-001 KRN-002 KRN-003 KRN-004 KRN-005 KRN-006 KRN-007 KRN-008 KRN-009 KRN-010 KRN-011 LOG-001 MAC-001 NET-001 NET-002 NET-003 NET-004 NET-005 NET-006 NET-007 NET-008 OS-001 PERS-001 PERS-002 SSH-001 SSH-002 SSH-003 SSH-004 SSH-005 SSH-006 SSH-007 SSH-008 SSH-009 SVC-001 TIME-001 UPD-001 UPD-002 UPD-003 WEB-001 WEB-002 WEB-003";
        let known: Vec<&str> = KNOWN.split(' ').collect();
        for p in PROFILES {
            let mut seen = std::collections::BTreeSet::new();
            for c in p.controls {
                assert!(seen.insert(*c), "{} repeats {c}", p.id);
                assert!(known.contains(c), "{c} is not a Guard check id");
            }
            assert!(p.controls.len() >= 10 && !p.about.is_empty());
        }
        assert!(profile("baseline").is_some() && profile("../x").is_none());
    }

    #[test]
    fn missing_checks_are_not_counted_as_passed() {
        let r: CheckReport = serde_json::from_str(
            r#"{"tool":"guard","schema":1,"findings":[
              {"id":"SSH-001","status":"fail","severity":"high","label":"Must","title":"Root login disabled","explanation":"Root can log in.","next_step":"owner"},
              {"id":"SSH-002","status":"pass","severity":"high","label":"Must","title":"Password authentication disabled","explanation":"ok","next_step":"owner"},
              {"id":"SSH-003","status":"unknown","severity":"high","label":"Must","title":"Keyboard-interactive off","explanation":"?","next_step":"owner"}
            ],"score":{"value":50,"passed_weight":1,"failed_weight":1,"unknown_weight":0,"failed_count":1,"unknown_count":0},"things_to_fix":1,"notices":[]}"#,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let res = evaluate(profile("development").unwrap(), &r);
        assert_eq!(res.controls[0].id, "SSH-001");
        assert_eq!(res.controls[0].status, "fail");
        assert!(
            res.controls[0].fix.contains("guard plan --module"),
            "{}",
            res.controls[0].fix
        );
        assert_eq!(res.passed, 0);
        assert_eq!(res.failed, 1);
        assert_eq!(
            res.not_checked,
            profile("development").unwrap().controls.len() - 1
        );
    }
}

//! `guard check`: read-only audit with score and Guard-only findings.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vps_ready::audit;
use vps_ready::facts::{self, Env, Facts};
use vps_ready::sys::{Fs, Runner};

use crate::breakin::{self, BreakinReview};
use crate::exposure;
use crate::finding::GuardFinding;
use crate::kev::{self, KevOptions};
use crate::score::{Score, score_of};
use crate::secrets;

/// Options for a check run.
#[derive(Debug, Clone, Default)]
pub struct CheckOptions {
    /// KEV options.
    pub kev: KevOptions,
    /// Include break-in review findings (default true).
    pub breakin: bool,
}

/// Full check report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    /// Tool name.
    pub tool: String,
    /// Schema version for saved JSON.
    pub schema: u32,
    /// Findings in stable order.
    pub findings: Vec<GuardFinding>,
    /// Score out of 100.
    pub score: Score,
    /// How many things need attention (failed + unknown).
    pub things_to_fix: u32,
    /// Notices from fact collection (cleaned elsewhere when printed).
    pub notices: Vec<String>,
    /// Break-in inventory when requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breakin: Option<BreakinReview>,
}

impl CheckReport {
    /// Whether every scored finding passed or was skipped.
    #[must_use]
    pub fn all_clear(&self) -> bool {
        self.things_to_fix == 0
    }
}

/// Runs a full check against `fs` / `runner`.
pub fn run_check(
    fs: &dyn Fs,
    runner: &dyn Runner,
    env: &Env,
    options: &CheckOptions,
) -> anyhow::Result<CheckReport> {
    let facts = facts::collect(fs, runner, env)?;
    Ok(run_check_with_facts(fs, runner, &facts, options))
}

/// Runs checks when facts are already collected.
#[must_use]
pub fn run_check_with_facts(
    fs: &dyn Fs,
    runner: &dyn Runner,
    facts: &Facts,
    options: &CheckOptions,
) -> CheckReport {
    let mut findings: Vec<GuardFinding> = Vec::new();

    match audit::catalog() {
        Ok(controls) => {
            let report = audit::run(controls, facts);
            findings.extend(report.findings.iter().map(GuardFinding::from_audit));
        }
        Err(e) => {
            findings.push(GuardFinding {
                id: "AUD-CATALOG-001".into(),
                status: crate::finding::Status::Unknown,
                severity: crate::finding::SeverityJson::High,
                label: crate::label::Label::Must,
                title: "Controls catalog could not be loaded".into(),
                explanation: format!("The embedded audit catalog failed to parse: {e}"),
                fix_id: None,
                next_step: crate::finding::Actor::Owner,
                detail: None,
            });
        }
    }

    // Modules for milestone 1: login, firewall, updates, kernel, exposure.
    // Upstream catalog already covers login/firewall/updates/kernel; add exposure+.
    findings.push(kev::check(fs, runner, facts, &options.kev));
    findings.push(exposure::check_databases(facts));
    findings.push(exposure::check_admin_panels(facts));
    findings.push(secrets::check(fs));

    let breakin = if options.breakin {
        let (review, brk) = breakin::check(fs, runner, facts);
        findings.extend(brk);
        Some(review)
    } else {
        None
    };

    // Stable order by id for identical scores across runs.
    findings.sort_by(|a, b| a.id.cmp(&b.id));

    let score = score_of(&findings);
    CheckReport {
        tool: "guard".into(),
        schema: 1,
        findings,
        score,
        things_to_fix: score.things_to_fix(),
        notices: facts.notices.clone(),
        breakin,
    }
}

/// Convenience: real host under `root`.
pub fn run_check_on_root(
    root: &Path,
    options: &CheckOptions,
) -> anyhow::Result<CheckReport> {
    use vps_ready::sys::{RealFs, RealRunner};

    let env = if root == Path::new("/") {
        Env::from_process()
    } else {
        Env::default()
    };
    run_check(&RealFs::new(root), &RealRunner, &env, options)
}

/// Path helper for CLI `--kev-file`.
#[must_use]
pub fn kev_options(file: Option<PathBuf>, fetch: bool) -> KevOptions {
    KevOptions {
        kev_file: file,
        fetch_kev: fetch,
    }
}

//! CISA KEV check with distro fixed-version mapping.
//!
//! No network unless `--fetch-kev` / `--fetch-security`. Without a security
//! map, the result is unknown (never a substring fail). A patched package
//! versions-compare as pass.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::Deserialize;
use vps_ready::facts::Facts;
use vps_ready::sys::{Cmd, Fs, Runner, SysError};

use crate::finding::{Actor, GuardFinding, SeverityJson, Status};
use crate::label::Label;
use crate::sanitize;
use crate::untrusted::UntrustedText;

/// Options for the KEV check.
#[derive(Debug, Clone, Default)]
pub struct KevOptions {
    /// Local KEV JSON catalog path.
    pub kev_file: Option<std::path::PathBuf>,
    /// Local CVE → fixed package version map (distro security data).
    pub security_file: Option<std::path::PathBuf>,
    /// Download the CISA KEV feed (network).
    pub fetch_kev: bool,
    /// Download a security map URL (network). Used with `--fetch-security`.
    pub fetch_security: bool,
    /// Optional URL when `--fetch-security` is set (owner-chosen).
    pub security_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KevCatalog {
    #[serde(default)]
    vulnerabilities: Vec<KevEntry>,
}

#[derive(Debug, Deserialize)]
struct KevEntry {
    #[serde(rename = "cveID", default)]
    cve_id: String,
}

/// Distro security map: CVE → packages with a fixed version.
#[derive(Debug, Deserialize, Default)]
struct SecurityMap {
    #[serde(default)]
    fixed: Vec<FixedPackage>,
}

#[derive(Debug, Deserialize)]
struct FixedPackage {
    cve: String,
    package: String,
    version: String,
}

/// Runs the exploited-flaws check.
#[must_use]
pub fn check(
    fs: &dyn Fs,
    runner: &dyn Runner,
    _facts: &Facts,
    options: &KevOptions,
) -> GuardFinding {
    let id = "EXP-KEV-001";
    let title = "Flaws being exploited now are known".to_owned();

    if options.kev_file.is_none() && !options.fetch_kev {
        return GuardFinding {
            id: id.into(),
            status: Status::Skip,
            severity: SeverityJson::High,
            label: Label::Must,
            title,
            explanation: "No KEV list was given. Pass --kev-file PATH or --fetch-kev, and a \
                 distro security map with --security-file (or --fetch-security), so Guard can \
                 compare fixed package versions. Guard does not contact the network unless you ask."
                .into(),
            fix_id: None,
            next_step: Actor::Owner,
            detail: None,
        };
    }

    let catalog = match load_kev(fs, runner, options) {
        Ok(c) => c,
        Err(reason) => {
            return unknown_finding(
                id,
                title,
                &format!("The KEV list could not be read. {reason}"),
            );
        }
    };

    if options.security_file.is_none() && !options.fetch_security {
        return unknown_finding(
            id,
            title,
            "A KEV list was given, but no distro security map. Pass --security-file PATH \
             (CVE to fixed package version) or --fetch-security. Without version data Guard \
             cannot decide pass or fail.",
        );
    }

    let security = match load_security(fs, runner, options) {
        Ok(s) => s,
        Err(reason) => {
            return unknown_finding(
                id,
                title,
                &format!("The distro security map could not be read. {reason}"),
            );
        }
    };

    let installed = match installed_versions(runner) {
        Ok(m) => m,
        Err(reason) => {
            return unknown_finding(
                id,
                title,
                &format!("Installed package versions could not be read. {reason}"),
            );
        }
    };

    let mut by_cve: BTreeMap<String, Vec<&FixedPackage>> = BTreeMap::new();
    for fix in &security.fixed {
        by_cve
            .entry(fix.cve.to_ascii_uppercase())
            .or_default()
            .push(fix);
    }

    let mut failed: Vec<String> = Vec::new();
    let mut unknown_reasons: Vec<String> = Vec::new();
    let mut checked = 0_usize;

    for entry in &catalog.vulnerabilities {
        let cve = entry.cve_id.trim();
        if cve.is_empty() {
            continue;
        }
        let key = cve.to_ascii_uppercase();
        let Some(fixes) = by_cve.get(&key) else {
            unknown_reasons.push(format!(
                "{cve}: no fixed package version in the security map"
            ));
            continue;
        };
        checked = checked.saturating_add(1);
        for fix in fixes {
            match installed.get(&fix.package) {
                None => {
                    // Package not installed: this fix row does not apply.
                }
                Some(installed_ver) => {
                    match compare_versions(runner, installed_ver, &fix.version) {
                        Ok(OrderingResult::Less) => {
                            failed.push(format!(
                                "{cve}: {} {} is older than fixed {}",
                                fix.package, installed_ver, fix.version
                            ));
                        }
                        Ok(OrderingResult::Greater | OrderingResult::Equal) => {}
                        Err(reason) => {
                            unknown_reasons.push(format!("{cve}: {reason}"));
                        }
                    }
                }
            }
        }
    }

    if !failed.is_empty() {
        let listed = sanitize::format_item_list(&failed);
        return GuardFinding {
            id: id.into(),
            status: Status::Fail,
            severity: SeverityJson::High,
            label: Label::Must,
            title,
            explanation: format!(
                "KEV CVEs map to installed packages that are older than the distro fixed \
                 version:\n{listed}\nUpdate those packages (and reboot if a kernel fix needs it)."
            ),
            fix_id: None,
            next_step: Actor::Owner,
            detail: Some(UntrustedText::from_raw(&failed.join("\n"))),
        };
    }

    if !unknown_reasons.is_empty() {
        let listed = sanitize::format_item_list(&unknown_reasons);
        return GuardFinding {
            id: id.into(),
            status: Status::Unknown,
            severity: SeverityJson::High,
            label: Label::Must,
            title,
            explanation: format!(
                "Some KEV CVEs could not be decided from the security map and installed \
                 versions:\n{listed}"
            ),
            fix_id: None,
            next_step: Actor::Owner,
            detail: Some(UntrustedText::from_raw(&unknown_reasons.join("\n"))),
        };
    }

    GuardFinding {
        id: id.into(),
        status: Status::Pass,
        severity: SeverityJson::High,
        label: Label::Must,
        title,
        explanation: format!(
            "Checked {} KEV entries against the distro security map ({} CVE rows with \
             package mappings applied). Installed versions meet the fixed versions, or the \
             mapped packages are not installed.",
            catalog.vulnerabilities.len(),
            checked
        ),
        fix_id: None,
        next_step: Actor::Assistant,
        detail: None,
    }
}

fn unknown_finding(id: &str, title: String, explanation: &str) -> GuardFinding {
    GuardFinding {
        id: id.into(),
        status: Status::Unknown,
        severity: SeverityJson::High,
        label: Label::Must,
        title,
        explanation: explanation.into(),
        fix_id: None,
        next_step: Actor::Owner,
        detail: None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OrderingResult {
    Less,
    Equal,
    Greater,
}

fn compare_versions(
    runner: &dyn Runner,
    installed: &str,
    fixed: &str,
) -> Result<OrderingResult, String> {
    // dpkg --compare-versions A lt B → exit 0 if A < B
    let lt = runner
        .run(
            &Cmd::new("dpkg")
                .arg("--compare-versions")
                .arg(installed)
                .arg("lt")
                .arg(fixed),
        )
        .map_err(|e| format!("dpkg --compare-versions failed: {e}"))?;
    if lt.status == 0 {
        return Ok(OrderingResult::Less);
    }
    let eq = runner
        .run(
            &Cmd::new("dpkg")
                .arg("--compare-versions")
                .arg(installed)
                .arg("eq")
                .arg(fixed),
        )
        .map_err(|e| format!("dpkg --compare-versions failed: {e}"))?;
    if eq.status == 0 {
        return Ok(OrderingResult::Equal);
    }
    let ge = runner
        .run(
            &Cmd::new("dpkg")
                .arg("--compare-versions")
                .arg(installed)
                .arg("ge")
                .arg(fixed),
        )
        .map_err(|e| format!("dpkg --compare-versions failed: {e}"))?;
    if ge.status == 0 {
        Ok(OrderingResult::Greater)
    } else {
        Err(format!(
            "could not compare versions {installed} and {fixed}"
        ))
    }
}

fn load_kev(fs: &dyn Fs, runner: &dyn Runner, options: &KevOptions) -> Result<KevCatalog, String> {
    if let Some(path) = &options.kev_file {
        let bytes = fs
            .read(path)
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        let text = String::from_utf8_lossy(&bytes);
        return serde_json::from_str(&text).map_err(|e| format!("parsing KEV JSON: {e}"));
    }
    if options.fetch_kev {
        let body = curl_https(
            runner,
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        )?;
        return serde_json::from_str(&body).map_err(|e| format!("parsing KEV JSON: {e}"));
    }
    Err("no KEV source".into())
}

fn load_security(
    fs: &dyn Fs,
    runner: &dyn Runner,
    options: &KevOptions,
) -> Result<SecurityMap, String> {
    if let Some(path) = &options.security_file {
        let bytes = fs
            .read(path)
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        let text = String::from_utf8_lossy(&bytes);
        return serde_json::from_str(&text).map_err(|e| format!("parsing security JSON: {e}"));
    }
    if options.fetch_security {
        let url = options.security_url.as_deref().ok_or_else(|| {
            " --fetch-security needs --security-url <https URL> (no default download)".to_owned()
        })?;
        if !url.starts_with("https://") {
            return Err("security URL must be https://".into());
        }
        let body = curl_https(runner, url)?;
        return serde_json::from_str(&body).map_err(|e| format!("parsing security JSON: {e}"));
    }
    Err("no security map source".into())
}

fn curl_https(runner: &dyn Runner, url: &str) -> Result<String, String> {
    let run = |program: &str| {
        runner.run(
            &Cmd::new(program)
                .arg("--proto")
                .arg("=https")
                .arg("--tlsv1.2")
                .arg("-fsSL")
                .arg(url)
                .timeout(Duration::from_secs(60)),
        )
    };
    let out = run("/usr/bin/curl")
        .or_else(|_| run("curl"))
        .map_err(|e: SysError| format!("downloading: {e}"))?;
    if !out.ok() {
        return Err(format!("curl exited {}", out.status));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn installed_versions(runner: &dyn Runner) -> Result<BTreeMap<String, String>, String> {
    let cmd = Cmd::new("dpkg-query")
        .arg("-W")
        .arg("-f=${Package}\t${Version}\n");
    let out = runner.run(&cmd).map_err(|e| format!("dpkg-query: {e}"))?;
    if !out.ok() {
        return Err(format!("dpkg-query exited {}", out.status));
    }
    let mut map = BTreeMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.splitn(2, '\t');
        let (Some(pkg), Some(ver)) = (parts.next(), parts.next()) else {
            continue;
        };
        let pkg = sanitize::clean(pkg.trim());
        let ver = sanitize::clean(ver.trim());
        if !pkg.is_empty() && !ver.is_empty() {
            map.insert(pkg, ver);
        }
        if map.len() >= 8000 {
            break;
        }
    }
    if map.is_empty() {
        return Err("dpkg-query returned no packages".into());
    }
    Ok(map)
}

/// Test helper: whether a security map entry would mark an install as old.
#[must_use]
pub fn cve_ids_from_kev_json(text: &str) -> BTreeSet<String> {
    let Ok(cat) = serde_json::from_str::<KevCatalog>(text) else {
        return BTreeSet::new();
    };
    cat.vulnerabilities
        .into_iter()
        .map(|e| e.cve_id)
        .filter(|s| !s.is_empty())
        .collect()
}

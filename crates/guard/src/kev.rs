//! CISA Known Exploited Vulnerabilities (KEV) check.
//!
//! No network is used unless the owner passes `--fetch-kev` or a local
//! `--kev-file`. File contents and CVE descriptions are never printed in
//! full; only CVE IDs and product names (cleaned) appear in findings.

use std::collections::BTreeSet;
use std::path::Path;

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
    /// When true, download the CISA KEV feed (requires network).
    pub fetch_kev: bool,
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
    #[serde(rename = "vendorProject", default)]
    vendor_project: String,
    #[serde(default)]
    product: String,
}

/// Runs the exploited-flaws check.
#[must_use]
pub fn check(
    fs: &dyn Fs,
    runner: &dyn Runner,
    facts: &Facts,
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
            explanation: "No KEV list was given. Pass --kev-file PATH or --fetch-kev to check \
                 for flaws that are being exploited now. Guard does not contact the network \
                 unless you ask."
                .into(),
            fix_id: None,
            next_step: Actor::Owner,
            detail: None,
        };
    }

    let catalog = match load_catalog(fs, runner, options) {
        Ok(c) => c,
        Err(reason) => {
            return GuardFinding {
                id: id.into(),
                status: Status::Unknown,
                severity: SeverityJson::High,
                label: Label::Must,
                title,
                explanation: format!(
                    "The exploited-flaws list could not be read. {reason} Nothing was changed \
                     on the server."
                ),
                fix_id: None,
                next_step: Actor::Owner,
                detail: Some(UntrustedText::from_raw(&reason)),
            };
        }
    };

    let packages = installed_names(runner);
    let kernel = facts
        .sysctl
        .as_ref()
        .and_then(|_| read_osrelease_kernel(fs))
        .unwrap_or_default();

    let mut hits: BTreeSet<String> = BTreeSet::new();
    for entry in &catalog.vulnerabilities {
        if entry.cve_id.is_empty() {
            continue;
        }
        let product = entry.product.to_ascii_lowercase();
        let vendor = entry.vendor_project.to_ascii_lowercase();
        let hay = format!("{vendor} {product}");
        let mut matched = false;
        if hay.contains("linux") && hay.contains("kernel") && !kernel.is_empty() {
            matched = true;
        }
        for pkg in &packages {
            let pkg_l = pkg.to_ascii_lowercase();
            if !product.is_empty() && (pkg_l.contains(&product) || product.contains(&pkg_l)) {
                matched = true;
                break;
            }
            if !vendor.is_empty() && pkg_l.contains(&vendor) {
                matched = true;
                break;
            }
        }
        if matched {
            hits.insert(sanitize::clean(&entry.cve_id));
            if hits.len() >= 20 {
                break;
            }
        }
    }

    if hits.is_empty() {
        return GuardFinding {
            id: id.into(),
            status: Status::Pass,
            severity: SeverityJson::High,
            label: Label::Must,
            title,
            explanation: format!(
                "Checked {} KEV entries against installed package names and the kernel \
                 hint ({kernel}). No name match stood out. This is not a full CVE scan; \
                 replace packages the owner suspects after any break-in.",
                catalog.vulnerabilities.len(),
                kernel = if kernel.is_empty() {
                    "unknown"
                } else {
                    kernel.as_str()
                }
            ),
            fix_id: None,
            next_step: Actor::Assistant,
            detail: None,
        };
    }

    let list: Vec<String> = hits.iter().cloned().collect();
    let joined = list.join(", ");
    GuardFinding {
        id: id.into(),
        status: Status::Fail,
        severity: SeverityJson::High,
        label: Label::Must,
        title,
        explanation: format!(
            "The KEV list names products that look installed here. Matching CVE IDs \
             (for the owner to judge, not proof of compromise): {}. Update or replace \
             those packages, and reboot if a kernel fix needs it.",
            sanitize::clean(&joined)
        ),
        fix_id: None,
        next_step: Actor::Owner,
        detail: Some(UntrustedText::from_raw(&joined)),
    }
}

fn load_catalog(
    fs: &dyn Fs,
    runner: &dyn Runner,
    options: &KevOptions,
) -> Result<KevCatalog, String> {
    if let Some(path) = &options.kev_file {
        let bytes = fs
            .read(path)
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        let text = String::from_utf8_lossy(&bytes);
        return serde_json::from_str(&text).map_err(|e| format!("parsing KEV JSON: {e}"));
    }
    if options.fetch_kev {
        // Full path + argv list only; never build a shell string.
        let out = runner
            .run(
                &Cmd::new("/usr/bin/curl")
                    .arg("--proto")
                    .arg("=https")
                    .arg("--tlsv1.2")
                    .arg("-fsSL")
                    .arg("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
                    .timeout(std::time::Duration::from_secs(60)),
            )
            .or_else(|_| {
                runner.run(
                    &Cmd::new("curl")
                        .arg("--proto")
                        .arg("=https")
                        .arg("--tlsv1.2")
                        .arg("-fsSL")
                        .arg("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
                        .timeout(std::time::Duration::from_secs(60)),
                )
            })
            .map_err(|e: SysError| format!("downloading KEV feed: {e}"))?;
        if !out.ok() {
            return Err(format!("curl exited {}", out.status));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        return serde_json::from_str(&text).map_err(|e| format!("parsing KEV JSON: {e}"));
    }
    Err("no KEV source".into())
}

fn installed_names(runner: &dyn Runner) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let cmd = Cmd::new("dpkg-query").arg("-W").arg("-f=${Package}\n");
    if let Ok(out) = runner.run(&cmd)
        && out.ok()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let name = sanitize::clean(line.trim());
            if !name.is_empty() {
                names.insert(name);
            }
            if names.len() >= 5000 {
                break;
            }
        }
    }
    names
}

fn read_osrelease_kernel(fs: &dyn Fs) -> Option<String> {
    let bytes = fs.read(Path::new("/proc/sys/kernel/osrelease")).ok()?;
    Some(sanitize::clean(&String::from_utf8_lossy(&bytes).trim()))
}

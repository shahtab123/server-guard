//! Known flaws (CVEs) in the installed system packages, with severity, the fixed version, whether
//! your repositories already offer the fix, and whether a restart is needed.
//!
//! Guard has no vulnerability database of its own. It asks OSV (osv.dev), which republishes the
//! Debian security tracker and the Ubuntu security notices, and sends only package names and
//! versions (the same promise as Code watch). It is blocked by `guard offline on`. Severity is the
//! CVSS v3 base score worked out from the vector the advisory carries; an advisory with no vector
//! shows "unrated" and is never guessed.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::sanitize;

const OSV_QUERY: &str = "https://api.osv.dev/v1/querybatch";
const OSV_VULN: &str = "https://api.osv.dev/v1/vulns/";
const MAX_PACKAGES: usize = 6000;
const MAX_DETAILS: usize = 3000;
/// Where the last result is kept, so the page can show it without asking again.
pub const LAST: &str = "/var/lib/guard/cves/last.json";
const MARK: &str = "@@GUARD@@";

/// One installed source package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pkg {
    /// Source package name (what the advisories use).
    pub source: String,
    /// Source version.
    pub version: String,
    /// Binary packages built from it, installed here.
    pub binaries: Vec<String>,
}

/// One known flaw in one installed package.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Flaw {
    /// `CVE-2024-1234`.
    pub cve: String,
    /// Source package.
    pub package: String,
    /// Installed version.
    pub installed: String,
    /// CVSS v3 base score, when the advisory has a vector.
    pub score: Option<f32>,
    /// `critical`, `high`, `medium`, `low` or `unrated`.
    pub rating: String,
    /// The version that fixes it, if one exists for this release.
    pub fixed: Option<String>,
    /// `update`, `repo` or `none`: fix is installable now, fix exists but is not offered yet, no fix yet.
    pub patch: String,
    /// Whether applying the fix needs a reboot rather than a service restart.
    pub reboot: bool,
    /// The installed packages whose offered update contains the fix.
    #[serde(default)]
    pub upgrade: Vec<String>,
}

/// The whole result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Report {
    /// The advisory feed that was asked, like `Debian:12`.
    pub ecosystem: String,
    /// Source packages checked.
    pub checked: usize,
    /// Findings, worst first.
    pub flaws: Vec<Flaw>,
    /// The system already says a reboot is waiting.
    pub reboot_pending: bool,
    /// Notes in plain words.
    pub notes: Vec<String>,
    /// Unix time of the scan.
    #[serde(default)]
    pub scanned: u64,
}

/// The advisory ecosystem name for this system, or `None` when it is not Debian or Ubuntu.
#[must_use]
pub fn ecosystem(os_release: &str) -> Option<String> {
    let get = |k: &str| {
        os_release.lines().find_map(|l| {
            l.strip_prefix(k)
                .and_then(|r| r.strip_prefix('='))
                .map(|v| v.trim().trim_matches('"').to_owned())
        })
    };
    let id = get("ID")?;
    let ver = get("VERSION_ID")?;
    if ver.is_empty() || !ver.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }
    match id.as_str() {
        "debian" => Some(format!("Debian:{ver}")),
        "ubuntu" => {
            let lts = ver.ends_with(".04")
                && ver
                    .split('.')
                    .next()
                    .and_then(|y| y.parse::<u32>().ok())
                    .is_some_and(|y| y % 2 == 0);
            Some(if lts {
                format!("Ubuntu:{ver}:LTS")
            } else {
                format!("Ubuntu:{ver}")
            })
        }
        _ => None,
    }
}

/// Installed packages from `dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\t${source:Package}\t${source:Version}\n'`.
#[must_use]
pub fn parse_installed(text: &str) -> Vec<Pkg> {
    let mut by: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() != 4 || !f[0].starts_with("ii") {
            continue;
        }
        let (bin, src, ver) = (f[1].trim(), f[2].trim(), f[3].trim());
        if !sane(bin) || !sane(src) || !sane(ver) {
            continue;
        }
        by.entry((src.to_owned(), ver.to_owned()))
            .or_default()
            .push(bin.to_owned());
    }
    by.into_iter()
        .take(MAX_PACKAGES)
        .map(|((source, version), binaries)| Pkg {
            source,
            version,
            binaries,
        })
        .collect()
}

fn sane(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 120
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.:~_".contains(c))
}

fn sane_osv(s: &str) -> bool {
    s.len() <= 40 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// `DEBIAN-CVE-2024-1` gives `CVE-2024-1`.
fn cve_of(id: &str) -> &str {
    id.find("CVE-").map_or(id, |i| &id[i..])
}

/// The request body: names and versions only.
#[must_use]
pub fn query_body(eco: &str, pkgs: &[Pkg]) -> String {
    json!({"queries": pkgs.iter().map(|p| json!({"package": {"name": p.source, "ecosystem": eco}, "version": p.version})).collect::<Vec<_>>()}).to_string()
}

/// The advisory ids (`DEBIAN-CVE-...`) found per package, in request order. Other advisory kinds
/// (USN, DSA) are dropped because the CVE entry carries the same fix and keeps the list free of
/// duplicates.
#[must_use]
pub fn parse_answer(text: &str, n: usize) -> Option<Vec<Vec<String>>> {
    let v: Value = serde_json::from_str(text).ok()?;
    let r = v.get("results")?.as_array()?;
    if r.len() != n {
        return None;
    }
    Some(
        r.iter()
            .map(|x| {
                let mut ids: Vec<String> = x
                    .get("vulns")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|v| v.get("id").and_then(Value::as_str))
                    .filter(|id| id.contains("CVE-") && sane_osv(id))
                    .map(str::to_owned)
                    .collect();
                ids.sort_by_key(|id| cve_of(id).to_owned());
                ids.dedup_by_key(|id| cve_of(id).to_owned());
                ids
            })
            .collect(),
    )
}

/// CVSS v3.x base score from a vector like `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`.
#[must_use]
pub fn cvss3(vector: &str) -> Option<f32> {
    let mut parts = vector.split('/');
    if !parts.next()?.starts_with("CVSS:3") {
        return None;
    }
    let m: BTreeMap<&str, &str> = parts.filter_map(|p| p.split_once(':')).collect();
    let scope_changed = match *m.get("S")? {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let av = match *m.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match *m.get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let pr = match (*m.get("PR")?, scope_changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match *m.get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let cia = |k: &str| match m.get(k).copied() {
        Some("H") => Some(0.56),
        Some("L") => Some(0.22),
        Some("N") => Some(0.0),
        _ => None,
    };
    let iss = 1.0 - (1.0 - cia("C")?) * (1.0 - cia("I")?) * (1.0 - cia("A")?);
    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02_f64).powi(15)
    } else {
        6.42 * iss
    };
    let expl = 8.22 * av * ac * pr * ui;
    if impact <= 0.0 {
        return Some(0.0);
    }
    let raw = if scope_changed {
        (1.08 * (impact + expl)).min(10.0)
    } else {
        (impact + expl).min(10.0)
    };
    Some(roundup(raw) as f32)
}

fn roundup(x: f64) -> f64 {
    let i = (x * 100_000.0).round() as i64;
    if i % 10_000 == 0 {
        i as f64 / 100_000.0
    } else {
        ((i / 10_000) + 1) as f64 / 10.0
    }
}

/// `critical`, `high`, `medium`, `low` or `unrated`.
#[must_use]
pub fn rating(score: Option<f32>) -> &'static str {
    match score {
        None => "unrated",
        Some(s) if s >= 9.0 => "critical",
        Some(s) if s >= 7.0 => "high",
        Some(s) if s >= 4.0 => "medium",
        Some(s) if s > 0.0 => "low",
        Some(_) => "unrated",
    }
}

/// What one advisory says about one package in this ecosystem.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Detail {
    /// CVSS v3 base score.
    pub score: Option<f32>,
    /// Fixed version per source package name.
    pub fixed: BTreeMap<String, String>,
}

/// Reads one OSV advisory.
#[must_use]
pub fn parse_detail(text: &str, eco: &str) -> Option<(String, Detail)> {
    let v: Value = serde_json::from_str(text).ok()?;
    let id = v.get("id")?.as_str()?;
    let cve = id.find("CVE-").map(|i| id[i..].to_owned())?;
    let score = v.get("severity").and_then(Value::as_array).and_then(|a| {
        a.iter()
            .filter_map(|s| s.get("score").and_then(Value::as_str))
            .find_map(cvss3)
    });
    let mut fixed = BTreeMap::new();
    for a in v
        .get("affected")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let p = a.get("package");
        if p.and_then(|p| p.get("ecosystem")).and_then(Value::as_str) != Some(eco) {
            continue;
        }
        let Some(name) = p.and_then(|p| p.get("name")).and_then(Value::as_str) else {
            continue;
        };
        for r in a
            .get("ranges")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            for e in r
                .get("events")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or_default()
            {
                if let Some(f) = e.get("fixed").and_then(Value::as_str)
                    && sane(f)
                {
                    fixed.insert(name.to_owned(), f.to_owned());
                }
            }
        }
    }
    Some((cve, Detail { score, fixed }))
}

/// Upgrades the simulator would install: `binary -> new version`, from `apt-get -s dist-upgrade`.
#[must_use]
pub fn parse_upgrades(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| {
            let r = l.strip_prefix("Inst ")?;
            let name = r.split_whitespace().next()?;
            let new = r.split('(').nth(1)?.split_whitespace().next()?;
            (sane(name) && sane(new)).then(|| (name.to_owned(), new.to_owned()))
        })
        .collect()
}

/// Source packages whose fixes only take effect after a reboot: the kernel, the C library, systemd, the boot loader.
#[must_use]
pub fn source_needs_reboot(source: &str) -> bool {
    source == "linux"
        || source.starts_with("linux-")
        || matches!(
            source,
            "glibc" | "eglibc" | "dbus" | "intel-microcode" | "amd64-microcode"
        )
        || source.starts_with("systemd")
        || source.starts_with("grub")
}

/// A package whose update needs a reboot rather than a restart.
#[must_use]
pub fn needs_reboot(binary: &str) -> bool {
    binary.starts_with("linux-image")
        || binary.starts_with("linux-modules")
        || binary == "libc6"
        || binary.starts_with("systemd")
        || binary == "dbus"
        || binary.starts_with("grub")
}

fn dpkg_lt(a: &str, b: &str) -> bool {
    Command::new("dpkg")
        .args(["--compare-versions", a, "lt", b])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn curl_path() -> Result<&'static str, String> {
    ["/usr/bin/curl", "/bin/curl"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .ok_or_else(|| "curl is not installed. Install it with: apt install curl".to_owned())
}

fn base_curl() -> Result<Command, String> {
    let mut c = Command::new(curl_path()?);
    c.args([
        "--silent",
        "--show-error",
        "--fail",
        "--max-time",
        "90",
        "--proto",
        "=https",
        "--tlsv1.2",
        "--max-redirs",
        "0",
    ])
    .env_clear()
    .env("PATH", "/usr/bin:/bin");
    Ok(c)
}

fn ask_batch(body: &str) -> Result<String, String> {
    let mut child = base_curl()?
        .args([
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            OSV_QUERY,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not run curl: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("no input")?
        .write_all(body.as_bytes())
        .map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "the advisory service did not answer: {}",
            sanitize::clean(
                String::from_utf8_lossy(&out.stderr)
                    .lines()
                    .next()
                    .unwrap_or("")
            )
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Fetches advisories for the ids: 40 per curl run so the connection is reused, six runs at once.
fn fetch_details(ids: &[String]) -> Result<Vec<String>, String> {
    let chunks: Vec<&[String]> = ids.chunks(40).collect();
    let mut all = Vec::new();
    for group in chunks.chunks(6) {
        let results: Vec<Result<Vec<String>, String>> = std::thread::scope(|s| {
            group
                .iter()
                .map(|chunk| s.spawn(move || fetch_chunk(chunk)))
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap_or_else(|_| Err("a lookup crashed".into())))
                .collect()
        });
        for r in results {
            all.extend(r?);
        }
    }
    Ok(all)
}

fn fetch_chunk(chunk: &[String]) -> Result<Vec<String>, String> {
    let mut c = base_curl()?;
    c.args(["-w", &format!("\n{MARK}\n")]);
    for id in chunk {
        c.arg(format!("{OSV_VULN}{id}"));
    }
    let out = c
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("could not run curl: {e}"))?;
    // A missing advisory makes curl exit non-zero but the others are still printed.
    Ok(String::from_utf8_lossy(&out.stdout)
        .split(MARK)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect())
}

fn run(program: &str, args: &[&str]) -> String {
    Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

/// Works out the report from the pieces. Pure, so it is tested without a network.
#[must_use]
pub fn build(
    eco: &str,
    pkgs: &[Pkg],
    ids: &[Vec<String>],
    details: &BTreeMap<String, Detail>,
    upgrades: &BTreeMap<String, String>,
    newer: &dyn Fn(&str, &str) -> bool,
) -> Report {
    let mut flaws = Vec::new();
    for (p, list) in pkgs.iter().zip(ids) {
        for id in list {
            let cve = cve_of(id);
            let d = details.get(cve);
            let fixed = d.and_then(|d| d.fixed.get(&p.source)).cloned();
            let upgrade: Vec<String> = fixed
                .as_ref()
                .map(|f| {
                    p.binaries
                        .iter()
                        .filter(|b| upgrades.get(*b).is_some_and(|v| !newer(v, f)))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            let offered = upgrade.first().cloned();
            let patch = match (&fixed, &offered) {
                (None, _) => "none",
                (Some(_), Some(_)) => "update",
                (Some(_), None) => "repo",
            };
            let reboot = source_needs_reboot(&p.source)
                || offered.as_deref().is_some_and(needs_reboot)
                || (offered.is_none() && p.binaries.iter().any(|b| needs_reboot(b)));
            let score = d.and_then(|d| d.score);
            flaws.push(Flaw {
                cve: cve.to_owned(),
                package: p.source.clone(),
                installed: p.version.clone(),
                score,
                rating: rating(score).to_owned(),
                fixed,
                patch: patch.to_owned(),
                reboot,
                upgrade,
            });
        }
    }
    flaws.sort_by(|a, b| {
        b.score
            .unwrap_or(-1.0)
            .partial_cmp(&a.score.unwrap_or(-1.0))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| a.cve.cmp(&b.cve))
    });
    Report {
        ecosystem: eco.to_owned(),
        checked: pkgs.len(),
        flaws,
        reboot_pending: false,
        notes: vec![],
        scanned: 0,
    }
}

/// Asks the advisory service about these packages and builds the report. `upgrades` are the updates the
/// repositories already offer (empty for a container image). Needs the network.
pub fn query_packages(
    eco: &str,
    pkgs: &[Pkg],
    upgrades: &BTreeMap<String, String>,
) -> Result<Report, String> {
    let eco = eco.to_owned();
    let mut ids: Vec<Vec<String>> = Vec::new();
    for chunk in pkgs.chunks(500) {
        let ans = ask_batch(&query_body(&eco, chunk))?;
        ids.extend(
            parse_answer(&ans, chunk.len())
                .ok_or("The advisory service gave an answer Guard could not read.")?,
        );
    }
    let unique: BTreeSet<String> = ids.iter().flatten().cloned().collect();
    let mut notes = Vec::new();
    let mut want: Vec<String> = unique.iter().cloned().collect();
    if want.len() > MAX_DETAILS {
        notes.push(format!(
            "{} flaws were found; severity and fixes are shown for the first {MAX_DETAILS}.",
            want.len()
        ));
        want.truncate(MAX_DETAILS);
    }
    let mut details = BTreeMap::new();
    for text in fetch_details(&want)? {
        if let Some((cve, d)) = parse_detail(&text, &eco) {
            details.insert(cve, d);
        }
    }
    let mut r = build(&eco, pkgs, &ids, &details, upgrades, &|a, b| dpkg_lt(a, b));
    r.scanned = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    r.notes = notes;
    Ok(r)
}

/// Scans this system. Needs the network (the advisory service) and is refused in offline mode.
pub fn scan() -> Result<Report, String> {
    if let Some(m) = crate::offline::refusal("ask the advisory service about packages") {
        return Err(m);
    }
    let eco = ecosystem(&std::fs::read_to_string("/etc/os-release").unwrap_or_default())
        .ok_or("The known-flaws list works on Debian and Ubuntu only.")?;
    let pkgs = parse_installed(&run(
        "dpkg-query",
        &[
            "-W",
            "-f=${db:Status-Abbrev}\t${Package}\t${source:Package}\t${source:Version}\n",
        ],
    ));
    if pkgs.is_empty() {
        return Err("Guard could not read the installed packages.".into());
    }
    let mut r = query_packages(
        &eco,
        &pkgs,
        &parse_upgrades(&run("apt-get", &["-s", "dist-upgrade"])),
    )?;
    r.reboot_pending = Path::new("/var/run/reboot-required").exists();
    r.notes.push(
        "Only package names and versions were sent to osv.dev. A flaw is listed when the advisory says your installed version is affected; Guard changes nothing."
            .into(),
    );
    save(&r);
    Ok(r)
}

fn save(r: &Report) {
    if let Some(dir) = Path::new(LAST).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(t) = serde_json::to_string(r) {
        let _ = std::fs::write(LAST, t);
    }
}

/// The last saved result, if any.
#[must_use]
pub fn last() -> Option<Report> {
    serde_json::from_str(&std::fs::read_to_string(LAST).ok()?).ok()
}

/// Plain-word text for the terminal.
#[must_use]
pub fn render(r: &Report) -> String {
    let count = |k: &str| r.flaws.iter().filter(|f| f.rating == k).count();
    let mut t = format!(
        "Checked {} packages against the {} security advisories: {} known flaws ({} critical, {} high, {} medium, {} low, {} unrated).\n",
        r.checked,
        r.ecosystem,
        r.flaws.len(),
        count("critical"),
        count("high"),
        count("medium"),
        count("low"),
        count("unrated")
    );
    let fixable = r.flaws.iter().filter(|f| f.patch == "update").count();
    t.push_str(&format!(
        "{fixable} of them can be fixed by installing updates your repositories already offer.\n"
    ));
    if r.reboot_pending {
        t.push_str("This server is already waiting for a reboot from an earlier update.\n");
    }
    for f in r.flaws.iter().take(60) {
        let score = f.score.map_or("  - ".to_owned(), |s| format!("{s:4.1}"));
        let fix = match (f.patch.as_str(), &f.fixed) {
            ("update", Some(v)) => format!(
                "fixed in {v}: update available{}",
                if f.reboot {
                    ", needs a reboot"
                } else {
                    ", restart the service after"
                }
            ),
            ("repo", Some(v)) => {
                format!("fixed in {v}, not offered by your repositories yet: run apt update")
            }
            _ => "no fix published yet".to_owned(),
        };
        t.push_str(&format!(
            "  {score} {:8} {:16} {} {}: {fix}\n",
            f.rating, f.cve, f.package, f.installed
        ));
    }
    if r.flaws.len() > 60 {
        t.push_str(&format!(
            "  ... and {} more (worst first).\n",
            r.flaws.len() - 60
        ));
    }
    for n in &r.notes {
        t.push_str(&format!("{n}\n"));
    }
    t
}

/// `guard cves ...`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["scan"] | [] => {
            let r = scan().map_err(anyhow::Error::msg)?;
            print!("{}", render(&r));
            Ok(u8::from(!r.flaws.is_empty()))
        }
        ["scan", "--json"] => {
            let r = scan().map_err(anyhow::Error::msg)?;
            println!("{}", serde_json::to_string(&r)?);
            Ok(u8::from(!r.flaws.is_empty()))
        }
        ["last"] => {
            match last() {
                Some(r) => print!("{}", render(&r)),
                None => println!("No scan yet. Run: sudo guard cves scan"),
            }
            Ok(0)
        }
        ["last", "--json"] => {
            println!("{}", serde_json::to_string(&last())?);
            Ok(0)
        }
        ["update", rest @ ..] => crate::cveupdate::cli(rest),
        _ => anyhow::bail!(
            "usage: guard cves scan [--json] | last [--json] | update plan|apply|undo|history"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecosystem_names() {
        assert_eq!(
            ecosystem("ID=debian\nVERSION_ID=\"12\"").as_deref(),
            Some("Debian:12")
        );
        assert_eq!(
            ecosystem("ID=ubuntu\nVERSION_ID=\"22.04\"").as_deref(),
            Some("Ubuntu:22.04:LTS")
        );
        assert_eq!(
            ecosystem("ID=ubuntu\nVERSION_ID=\"25.10\"").as_deref(),
            Some("Ubuntu:25.10")
        );
        assert_eq!(ecosystem("ID=fedora\nVERSION_ID=40"), None);
    }

    #[test]
    fn cvss_scores_match_the_published_examples() {
        assert_eq!(
            cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            Some(9.8)
        );
        assert_eq!(
            cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"),
            Some(5.3)
        );
        assert_eq!(
            cvss3("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
            Some(7.8)
        );
        assert_eq!(
            cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
            Some(6.1)
        );
        assert_eq!(
            cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
            Some(10.0)
        );
        assert_eq!(cvss3("CVSS:4.0/AV:N"), None);
        assert_eq!(cvss3("junk"), None);
        assert_eq!(rating(Some(9.8)), "critical");
        assert_eq!(rating(Some(5.3)), "medium");
        assert_eq!(rating(None), "unrated");
    }

    #[test]
    fn installed_packages_group_by_source_and_skip_removed_ones() {
        let p = parse_installed(
            "ii \tlibssl3\topenssl\t3.0.9-1\nii \topenssl\topenssl\t3.0.9-1\nrc \told\told\t1\nii \tbad name\tx\t1\n",
        );
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].source, "openssl");
        assert_eq!(p[0].binaries, vec!["libssl3", "openssl"]);
    }

    #[test]
    fn the_answer_keeps_only_cve_ids_and_checks_the_count() {
        let a = r#"{"results":[{"vulns":[{"id":"DEBIAN-CVE-2023-2975"},{"id":"USN-1234-1"},{"id":"UBUNTU-CVE-2023-2975"}]},{}]}"#;
        assert_eq!(
            parse_answer(a, 2),
            Some(vec![vec!["DEBIAN-CVE-2023-2975".to_owned()], vec![]])
        );
        assert_eq!(parse_answer(a, 3), None);
        assert_eq!(parse_answer("nope", 1), None);
    }

    #[test]
    fn an_advisory_gives_score_and_the_fix_for_this_release_only() {
        let t = r#"{"id":"DEBIAN-CVE-2023-2975","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"}],
          "affected":[{"package":{"name":"openssl","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.10-1~deb12u1"}]}]},
                      {"package":{"name":"openssl","ecosystem":"Debian:13"},"ranges":[{"events":[{"fixed":"3.0.10-1"}]}]}]}"#;
        let (cve, d) = parse_detail(t, "Debian:12").unwrap();
        assert_eq!(cve, "CVE-2023-2975");
        assert_eq!(d.score, Some(5.3));
        assert_eq!(
            d.fixed.get("openssl").map(String::as_str),
            Some("3.0.10-1~deb12u1")
        );
    }

    #[test]
    fn upgrades_are_read_from_the_simulation() {
        let u = parse_upgrades(
            "Inst libssl3 [3.0.9-1] (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])\nConf libssl3 (x)\n",
        );
        assert_eq!(
            u.get("libssl3").map(String::as_str),
            Some("3.0.11-1~deb12u2")
        );
    }

    #[test]
    fn kernel_libc_systemd_and_boot_loader_fixes_need_a_reboot() {
        for p in [
            "linux",
            "linux-signed-amd64",
            "glibc",
            "systemd",
            "systemd-cron",
            "dbus",
            "grub2",
            "intel-microcode",
        ] {
            assert!(source_needs_reboot(p), "{p}");
        }
        for p in ["openssl", "nginx", "linuxlogo", "apt", "bash"] {
            assert!(!source_needs_reboot(p), "{p}");
        }
    }

    #[test]
    fn the_report_says_whether_a_fix_is_installable_and_whether_it_needs_a_reboot() {
        let pkgs = vec![
            Pkg {
                source: "openssl".into(),
                version: "3.0.9-1".into(),
                binaries: vec!["libssl3".into()],
            },
            Pkg {
                source: "linux".into(),
                version: "6.1.1".into(),
                binaries: vec!["linux-image-amd64".into()],
            },
            Pkg {
                source: "foo".into(),
                version: "1".into(),
                binaries: vec!["foo".into()],
            },
        ];
        let ids = vec![
            vec!["CVE-1".to_owned()],
            vec!["CVE-2".to_owned()],
            vec!["CVE-3".to_owned(), "CVE-4".to_owned()],
        ];
        let mut details = BTreeMap::new();
        details.insert(
            "CVE-1".to_owned(),
            Detail {
                score: Some(9.8),
                fixed: [("openssl".to_owned(), "3.0.10".to_owned())].into(),
            },
        );
        details.insert(
            "CVE-2".to_owned(),
            Detail {
                score: Some(7.0),
                fixed: [("linux".to_owned(), "6.1.9".to_owned())].into(),
            },
        );
        details.insert(
            "CVE-3".to_owned(),
            Detail {
                score: None,
                fixed: [("foo".to_owned(), "2".to_owned())].into(),
            },
        );
        let up: BTreeMap<String, String> = [
            ("libssl3".to_owned(), "3.0.11".to_owned()),
            ("linux-image-amd64".to_owned(), "6.1.9".to_owned()),
        ]
        .into();
        // string compare is enough for these test versions
        let r = build("Debian:12", &pkgs, &ids, &details, &up, &|a, b| a < b);
        assert_eq!(r.flaws[0].cve, "CVE-1");
        assert_eq!(
            (
                r.flaws[0].patch.as_str(),
                r.flaws[0].reboot,
                r.flaws[0].rating.as_str()
            ),
            ("update", false, "critical")
        );
        assert_eq!(
            (r.flaws[1].patch.as_str(), r.flaws[1].reboot),
            ("update", true)
        );
        let c3 = r.flaws.iter().find(|f| f.cve == "CVE-3").unwrap();
        assert_eq!((c3.patch.as_str(), c3.rating.as_str()), ("repo", "unrated"));
        let c4 = r.flaws.iter().find(|f| f.cve == "CVE-4").unwrap();
        assert_eq!(c4.patch, "none");
        let text = render(&r);
        assert!(
            text.contains("4 known flaws")
                && text.contains("no fix published yet")
                && text.contains("run apt update"),
            "{text}"
        );
    }
}

//! Containers: find the ones that run as root or mount sensitive host folders, and look up known flaws in the
//! packages inside the images they use.
//!
//! The checks read `docker inspect` only. The image scan never starts an image: it makes a stopped copy with
//! `docker create`, copies out the package list (`/var/lib/dpkg/status`) and `/etc/os-release`, removes the copy
//! and asks osv.dev about the package names and versions. It covers Debian and Ubuntu based images; others are
//! listed as not scanned. The scan needs the network and is refused in offline mode. Guard changes no container.

use std::collections::BTreeMap;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cves::{self, Pkg};
use crate::sanitize;

/// Seconds after which a run stops starting new image scans.
const BUDGET_SECS: u64 = 170;
const DIR: &str = "/var/lib/guard/containerscan";
const SENSITIVE: &[&str] = &[
    "/",
    "/etc",
    "/root",
    "/home",
    "/proc",
    "/sys",
    "/boot",
    "/dev",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/var/lib/docker",
    "/var/run/docker.sock",
    "/run/docker.sock",
];

/// One problem with a container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    pub severity: String,
    pub title: String,
    pub why: String,
    pub evidence: String,
}

/// One container and what is wrong with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    pub name: String,
    pub image: String,
    pub running: bool,
    pub issues: Vec<Issue>,
}

/// The flaws found in one image.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImageResult {
    pub image: String,
    /// `scanned` or `not scanned`.
    pub status: String,
    pub reason: String,
    pub ecosystem: String,
    pub packages: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub unrated: usize,
    /// Flaws with a fixed version: a newer image or a rebuild removes them.
    pub fixable: usize,
    /// Worst first, at most 8: `CVE package installed -> fixed (rating)`.
    pub worst: Vec<String>,
}

/// The saved result.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub time: u64,
    pub containers: Vec<Note>,
    pub images: Vec<ImageResult>,
    /// Whether the image scan ran (it is opt-in because it uses the network).
    pub images_scanned: bool,
    pub notes: Vec<String>,
}

fn is_sensitive(src: &str) -> bool {
    let s = src.trim_end_matches('/');
    let s = if s.is_empty() { "/" } else { s };
    SENSITIVE
        .iter()
        .any(|p| s == *p || (*p != "/" && s.starts_with(&format!("{p}/"))))
}

fn issue(sev: &str, title: &str, why: &str, ev: String) -> Issue {
    Issue {
        severity: sev.into(),
        title: title.into(),
        why: why.into(),
        evidence: ev,
    }
}

/// Root-user and host-mount checks over `docker inspect` JSON.
#[must_use]
pub fn analyze(inspect: &Value) -> Vec<Note> {
    let mut out = Vec::new();
    for c in inspect.as_array().map(Vec::as_slice).unwrap_or_default() {
        let get = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
        let cfg = c.get("Config").unwrap_or(&Value::Null);
        let host = c.get("HostConfig").unwrap_or(&Value::Null);
        let name = sanitize::clean(get(c, "Name").trim_start_matches('/'));
        let image = sanitize::clean(&get(cfg, "Image"));
        let running = c
            .pointer("/State/Running")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let user = get(cfg, "User");
        let mut issues = Vec::new();
        let root = user.is_empty()
            || user == "0"
            || user == "root"
            || user.starts_with("0:")
            || user.starts_with("root:");
        if root {
            issues.push(issue(
                "medium",
                "Runs as root inside the container",
                "If the program inside is hacked, the attacker is root in the container and has a much easier way to reach the server. Set a non-root user in the image or with --user.",
                format!("Config.User = {}", if user.is_empty() { "(not set, so root)".to_owned() } else { sanitize::clean(&user) }),
            ));
        }
        if host.get("Privileged").and_then(Value::as_bool) == Some(true) {
            issues.push(issue(
                "high",
                "Runs privileged",
                "A privileged container has nearly the same power as the server itself.",
                "HostConfig.Privileged = true".into(),
            ));
        }
        for m in c
            .get("Mounts")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            if get(m, "Type") != "bind" {
                continue;
            }
            let src = sanitize::clean(&get(m, "Source"));
            let dst = sanitize::clean(&get(m, "Destination"));
            let rw = m.get("RW").and_then(Value::as_bool).unwrap_or(true);
            let ev = format!(
                "{src} -> {dst} ({})",
                if rw { "read-write" } else { "read-only" }
            );
            if src.ends_with("docker.sock") {
                issues.push(issue(
                    "high",
                    "The Docker socket is mounted",
                    "A program with the socket can start any container and take over the server.",
                    ev,
                ));
            } else if is_sensitive(&src) {
                issues.push(issue(
                    if rw { "high" } else { "medium" },
                    "A sensitive host folder is mounted",
                    "Folders like /, /etc, /root, /proc and /var/lib/docker let a program in the container read or change the server itself.",
                    ev,
                ));
            } else if rw {
                issues.push(issue(
                    "low",
                    "A host folder is mounted read-write",
                    "The container can change files on the server in that folder. Make it read-only if it only needs to read.",
                    ev,
                ));
            }
        }
        out.push(Note {
            name,
            image,
            running,
            issues,
        });
    }
    out.sort_by_key(|n| {
        std::cmp::Reverse(
            n.issues
                .iter()
                .map(|i| rank(&i.severity))
                .max()
                .unwrap_or(0),
        )
    });
    out
}

fn rank(s: &str) -> u8 {
    match s {
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// Packages from the text of `/var/lib/dpkg/status`.
#[must_use]
pub fn parse_dpkg_status(text: &str) -> Vec<Pkg> {
    let mut by: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for rec in text.split("\n\n") {
        let f = |k: &str| rec.lines().find_map(|l| l.strip_prefix(k).map(str::trim));
        let (Some(pkg), Some(ver), Some(st)) = (f("Package:"), f("Version:"), f("Status:")) else {
            continue;
        };
        if !st.ends_with(" installed") || st.starts_with("deinstall") {
            continue;
        }
        let (source, sver) = match f("Source:") {
            Some(s) => match s.split_once(" (") {
                Some((n, v)) => (n.trim().to_owned(), v.trim_end_matches(')').to_owned()),
                None => (s.to_owned(), ver.to_owned()),
            },
            None => (pkg.to_owned(), ver.to_owned()),
        };
        by.entry((source, sver)).or_default().push(pkg.to_owned());
    }
    by.into_iter()
        .map(|((source, version), binaries)| Pkg {
            source,
            version,
            binaries,
        })
        .collect()
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn docker_inspect_all() -> Option<Value> {
    let ids = crate::panic::capture("docker", &["ps", "-aq", "--no-trunc"], 20);
    let ids: Vec<&str> = ids
        .split_whitespace()
        .filter(|i| i.chars().all(|c| c.is_ascii_hexdigit()))
        .collect();
    if ids.is_empty() {
        return None;
    }
    let mut args = vec!["inspect"];
    args.extend(ids);
    serde_json::from_str(&crate::panic::capture("docker", &args, 60)).ok()
}

/// The local checks (no network). Saves the result.
pub fn check() -> Report {
    let mut r = last().unwrap_or_default();
    r.time = now_secs();
    r.containers = docker_inspect_all()
        .map(|v| analyze(&v))
        .unwrap_or_default();
    r.notes = vec!["Read with docker inspect only. Nothing in any container was changed.".into()];
    if crate::panic::capture(
        "docker",
        &["version", "--format", "{{.Server.Version}}"],
        10,
    )
    .trim()
    .is_empty()
    {
        r.notes.push(
            "Docker is not installed or not running on this server, so there is nothing to check."
                .into(),
        );
    }
    save(&r);
    r
}

fn image_names(containers: &[Note]) -> Vec<String> {
    let mut v: Vec<String> = containers
        .iter()
        .map(|c| c.image.clone())
        .filter(|i| !i.is_empty())
        .collect();
    v.sort();
    v.dedup();
    v
}

fn valid_image(i: &str) -> bool {
    !i.is_empty()
        && i.len() < 200
        && !i.starts_with('-')
        && i.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/:._-@".contains(c))
}

fn scan_stub(image: &str) -> ImageResult {
    ImageResult {
        image: image.to_owned(),
        status: "not scanned".into(),
        reason: String::new(),
        ecosystem: String::new(),
        packages: 0,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        unrated: 0,
        fixable: 0,
        worst: Vec::new(),
    }
}

fn scan_image(image: &str, n: usize) -> ImageResult {
    let mut res = scan_stub(image);
    if !valid_image(image) {
        res.reason = "The image name has odd characters, so it was skipped.".into();
        return res;
    }
    let tmp = format!("{DIR}/tmp-{}-{n}", std::process::id());
    let _ = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&tmp);
    let cname = format!("guard-scan-{}-{n}", std::process::id());
    let made = crate::panic::capture("docker", &["create", "--name", &cname, image, "true"], 120);
    if made.trim().is_empty() {
        res.reason =
            "Docker could not make a stopped copy of the image (is it still on this server?)."
                .into();
        let _ = std::fs::remove_dir_all(&tmp);
        return res;
    }
    for (src, dst) in [
        ("/var/lib/dpkg/status", "status"),
        ("/etc/os-release", "os-release"),
    ] {
        crate::panic::capture(
            "docker",
            &[
                "cp",
                "-L",
                &format!("{cname}:{src}"),
                &format!("{tmp}/{dst}"),
            ],
            60,
        );
    }
    crate::panic::capture("docker", &["rm", "-f", &cname], 30);
    let status = std::fs::read_to_string(format!("{tmp}/status")).unwrap_or_default();
    let osr = std::fs::read_to_string(format!("{tmp}/os-release")).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&tmp);
    let Some(eco) = cves::ecosystem(&osr) else {
        res.reason = "Only Debian and Ubuntu based images can be scanned.".into();
        return res;
    };
    let pkgs = parse_dpkg_status(&status);
    if pkgs.is_empty() {
        res.reason = "No package list was found in the image.".into();
        return res;
    }
    res.ecosystem = eco.clone();
    res.packages = pkgs.len();
    match cves::query_packages(&eco, &pkgs, &BTreeMap::new()) {
        Ok(r) => {
            res.status = "scanned".into();
            for f in &r.flaws {
                match f.rating.as_str() {
                    "critical" => res.critical += 1,
                    "high" => res.high += 1,
                    "medium" => res.medium += 1,
                    "low" => res.low += 1,
                    _ => res.unrated += 1,
                }
                if f.fixed.is_some() {
                    res.fixable += 1;
                }
            }
            res.worst = r
                .flaws
                .iter()
                .take(8)
                .map(|f| {
                    format!(
                        "{} {} {} -> {} ({})",
                        f.cve,
                        f.package,
                        f.installed,
                        f.fixed.as_deref().unwrap_or("no fix yet"),
                        f.rating
                    )
                })
                .collect();
        }
        Err(e) => res.reason = e,
    }
    res
}

/// The image scan. Needs the network; refused in offline mode.
pub fn scan() -> Result<Report, String> {
    if let Some(m) = crate::offline::refusal("ask the advisory service about image packages") {
        return Err(m);
    }
    let mut r = check();
    let images = image_names(&r.containers);
    if images.is_empty() {
        r.notes
            .push("No container uses an image, so nothing was scanned.".into());
        save(&r);
        return Ok(r);
    }
    let started = std::time::Instant::now();
    let mut waiting = 0;
    for (n, img) in images.iter().take(12).enumerate() {
        if started.elapsed().as_secs() > BUDGET_SECS {
            waiting += 1;
            let mut x = scan_stub(img);
            x.reason = "Ran out of time in this run. Press the scan button again.".into();
            r.images.push(x);
        } else {
            r.images.push(scan_image(img, n));
        }
    }
    if waiting > 0 {
        r.notes.push(format!(
            "{waiting} image(s) are waiting: one run has a time limit."
        ));
    }
    if images.len() > 12 {
        r.notes.push(format!(
            "{} images were found; the first 12 were scanned.",
            images.len()
        ));
    }
    r.images_scanned = true;
    r.notes
        .push("Only package names and versions were sent to osv.dev. No image was started.".into());
    save(&r);
    Ok(r)
}

fn save(r: &Report) {
    let _ = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(DIR);
    if let Ok(j) = serde_json::to_string(r) {
        let _ = std::fs::write(format!("{DIR}/last.json"), j);
    }
}

/// The last saved result.
#[must_use]
pub fn last() -> Option<Report> {
    serde_json::from_slice(&std::fs::read(Path::new(DIR).join("last.json")).ok()?).ok()
}

/// `sudo guard containers check | scan | last [--json]`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let (cmd, json) = match a.as_slice() {
        [c @ ("check" | "scan" | "last")] => (*c, false),
        [c @ ("check" | "scan" | "last"), "--json"] => (*c, true),
        _ => anyhow::bail!("usage: guard containers check | scan | last [--json]"),
    };
    let rep = match cmd {
        "check" => Some(check()),
        "scan" => Some(scan().map_err(|e| anyhow::anyhow!(e))?),
        _ => last(),
    };
    if json {
        println!("{}", serde_json::to_string(&rep)?);
    } else if let Some(r) = rep {
        for n in &r.containers {
            println!("{} ({}): {} issue(s)", n.name, n.image, n.issues.len());
            for i in &n.issues {
                println!("  [{}] {} - {}", i.severity, i.title, i.evidence);
            }
        }
        for i in &r.images {
            println!("{}: {} {}", i.image, i.status, i.reason);
        }
    } else {
        println!("Not looked yet.");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_users_and_sensitive_mounts_are_found_with_evidence() {
        let v: Value = serde_json::from_str(
            r#"[{"Name":"/web","Config":{"Image":"nginx:1.25","User":""},"State":{"Running":true},
                 "HostConfig":{"Privileged":false},
                 "Mounts":[{"Type":"bind","Source":"/etc","Destination":"/host-etc","RW":true},
                           {"Type":"bind","Source":"/var/run/docker.sock","Destination":"/var/run/docker.sock","RW":true},
                           {"Type":"bind","Source":"/srv/site","Destination":"/site","RW":true},
                           {"Type":"bind","Source":"/srv/ro","Destination":"/ro","RW":false},
                           {"Type":"volume","Source":"/var/lib/docker/volumes/x","Destination":"/data","RW":true}]},
                {"Name":"/safe","Config":{"Image":"app:1","User":"1000:1000"},"State":{"Running":false},"HostConfig":{},"Mounts":[]}]"#,
        )
        .unwrap();
        let n = analyze(&v);
        assert_eq!(n.len(), 2);
        assert_eq!(n[0].name, "web");
        let t: Vec<&str> = n[0].issues.iter().map(|i| i.title.as_str()).collect();
        assert!(
            t.contains(&"Runs as root inside the container")
                && t.contains(&"The Docker socket is mounted")
        );
        assert!(
            t.contains(&"A sensitive host folder is mounted")
                && t.contains(&"A host folder is mounted read-write")
        );
        assert_eq!(n[0].issues.len(), 4, "{t:?}");
        assert!(
            n[0].issues
                .iter()
                .any(|i| i.evidence == "/etc -> /host-etc (read-write)")
        );
        assert_eq!(n[1].name, "safe");
        assert!(n[1].issues.is_empty());
    }

    #[test]
    fn sensitive_paths_are_exact_or_below_not_lookalikes() {
        assert!(
            is_sensitive("/")
                && is_sensitive("/etc/")
                && is_sensitive("/root/keys")
                && is_sensitive("/proc")
        );
        assert!(!is_sensitive("/etcetera") && !is_sensitive("/srv/etc") && !is_sensitive("/homes"));
    }

    #[test]
    fn dpkg_status_gives_source_packages_and_skips_removed_ones() {
        let t = "Package: libssl3\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.9-1\n\nPackage: openssl\nStatus: install ok installed\nVersion: 3.0.9-1\n\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 1\n\nPackage: libc6\nStatus: install ok installed\nSource: glibc (2.36-9)\nVersion: 2.36-9+deb12u1\n";
        let p = parse_dpkg_status(t);
        assert_eq!(p.len(), 2);
        let ssl = p.iter().find(|x| x.source == "openssl").unwrap();
        assert_eq!(ssl.version, "3.0.9-1");
        assert_eq!(ssl.binaries.len(), 2);
        assert_eq!(
            p.iter().find(|x| x.source == "glibc").unwrap().version,
            "2.36-9"
        );
        assert!(
            valid_image("nginx:1.25")
                && valid_image("ghcr.io/a/b@sha256:ab")
                && !valid_image("-v /:/x")
                && !valid_image("a b")
        );
    }
}

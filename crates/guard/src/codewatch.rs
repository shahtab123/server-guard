//! `guard codewatch`: warns when a package your apps use gets a known vulnerability.
//!
//! Off by default. When the owner turns it on for chosen folders, Guard reads the lock files there
//! (npm, Python requirements, Rust, PHP composer) and asks the public OSV database (api.osv.dev) about each
//! package. **Only package names and versions are sent**: no server name, address, file path or anything else.
//! Guard never changes your project; it only tells you.

use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::alerts::Alert;
use crate::sanitize;

/// Settings and results live here.
pub const DIR: &str = "/var/lib/guard/codewatch";
const OSV_URL: &str = "https://api.osv.dev/v1/querybatch";
const MAX_PACKAGES: usize = 5000;
const MAX_FILE: u64 = 20_000_000;
const SCAN_EVERY: u64 = 24 * 3600;

/// One package at one version.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Pkg {
    /// OSV ecosystem name.
    pub eco: &'static str,
    /// Package name.
    pub name: String,
    /// Exact version.
    pub version: String,
}

fn sane(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 120
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@/_.-+~:".contains(&b))
}

fn push(out: &mut Vec<Pkg>, eco: &'static str, name: &str, version: &str) {
    if sane(name) && sane(version) {
        out.push(Pkg {
            eco,
            name: name.to_owned(),
            version: version.to_owned(),
        });
    }
}

/// Packages from an npm `package-lock.json`.
#[must_use]
pub fn parse_npm(text: &str) -> Vec<Pkg> {
    let mut out = Vec::new();
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        return out;
    };
    if let Some(p) = v.get("packages").and_then(Value::as_object) {
        for (k, e) in p {
            if k.is_empty() || e.get("link").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let name = e
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| k.rsplit_once("node_modules/").map(|(_, n)| n.to_owned()));
            if let (Some(n), Some(ver)) = (name, e.get("version").and_then(Value::as_str)) {
                push(&mut out, "npm", &n, ver);
            }
        }
    } else if let Some(d) = v.get("dependencies").and_then(Value::as_object) {
        for (n, e) in d {
            if let Some(ver) = e.get("version").and_then(Value::as_str) {
                push(&mut out, "npm", n, ver);
            }
        }
    }
    out
}

/// Packages pinned with `==` in a `requirements.txt`.
#[must_use]
pub fn parse_requirements(text: &str) -> Vec<Pkg> {
    let mut out = Vec::new();
    for l in text.lines() {
        let l = l
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if let Some((n, v)) = l.split_once("==") {
            push(
                &mut out,
                "PyPI",
                n.split('[').next().unwrap_or("").trim(),
                v.trim(),
            );
        }
    }
    out
}

/// Packages from a `Cargo.lock` (only ones that come from a registry, not your own crates).
#[must_use]
pub fn parse_cargo(text: &str) -> Vec<Pkg> {
    let mut out = Vec::new();
    let (mut name, mut ver, mut registry) = (String::new(), String::new(), false);
    let mut flush = |n: &mut String, v: &mut String, r: &mut bool, out: &mut Vec<Pkg>| {
        if *r && !n.is_empty() {
            push(out, "crates.io", n, v);
        }
        n.clear();
        v.clear();
        *r = false;
    };
    for l in text.lines() {
        if l.trim() == "[[package]]" {
            flush(&mut name, &mut ver, &mut registry, &mut out);
        } else if let Some(v) = l.strip_prefix("name = ") {
            name = v.trim_matches('"').to_owned();
        } else if let Some(v) = l.strip_prefix("version = ") {
            ver = v.trim_matches('"').to_owned();
        } else if l.starts_with("source = \"registry+") {
            registry = true;
        }
    }
    flush(&mut name, &mut ver, &mut registry, &mut out);
    out
}

/// Packages from a PHP `composer.lock`.
#[must_use]
pub fn parse_composer(text: &str) -> Vec<Pkg> {
    let mut out = Vec::new();
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        return out;
    };
    for key in ["packages", "packages-dev"] {
        for p in v
            .get(key)
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            if let (Some(n), Some(ver)) = (
                p.get("name").and_then(Value::as_str),
                p.get("version").and_then(Value::as_str),
            ) {
                push(&mut out, "Packagist", n, ver.trim_start_matches('v'));
            }
        }
    }
    out
}

fn find_locks(dir: &Path, depth: u32, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten().take(5000) {
        let Ok(t) = e.file_type() else { continue };
        let name = e.file_name().to_string_lossy().into_owned();
        if t.is_symlink() {
            continue;
        }
        if t.is_dir() {
            if depth < 4
                && !matches!(
                    name.as_str(),
                    "node_modules" | ".git" | "target" | "vendor" | ".cache"
                )
            {
                find_locks(&e.path(), depth + 1, out);
            }
        } else if matches!(
            name.as_str(),
            "package-lock.json" | "requirements.txt" | "Cargo.lock" | "composer.lock"
        ) {
            out.push(e.path());
        }
    }
}

/// Every package named in the lock files under the folders.
#[must_use]
pub fn collect(folders: &[String]) -> Vec<Pkg> {
    let mut files = Vec::new();
    for f in folders {
        find_locks(Path::new(f), 0, &mut files);
    }
    let mut all = Vec::new();
    for p in files.iter().take(200) {
        if std::fs::metadata(p).map_or(true, |m| m.len() > MAX_FILE) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(p) else {
            continue;
        };
        all.extend(match p.file_name().and_then(|n| n.to_str()) {
            Some("package-lock.json") => parse_npm(&text),
            Some("requirements.txt") => parse_requirements(&text),
            Some("Cargo.lock") => parse_cargo(&text),
            Some("composer.lock") => parse_composer(&text),
            _ => Vec::new(),
        });
    }
    all.sort();
    all.dedup();
    all.truncate(MAX_PACKAGES);
    all
}

/// The request body for one batch of packages: names and versions only.
#[must_use]
pub fn query_body(pkgs: &[Pkg]) -> String {
    json!({"queries": pkgs.iter().map(|p| json!({"package": {"name": p.name, "ecosystem": p.eco}, "version": p.version})).collect::<Vec<_>>()}).to_string()
}

/// Advisory ids per package, in the same order as the request. Safe against odd answers.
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
                x.get("vulns")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|v| v.get("id").and_then(Value::as_str))
                    .filter(|id| sane(id))
                    .take(10)
                    .map(str::to_owned)
                    .collect()
            })
            .collect(),
    )
}

fn ask_osv(body: &str) -> Result<String, String> {
    if let Some(m) = crate::offline::refusal("ask OSV about packages") {
        return Err(m);
    }
    let curl = ["/usr/bin/curl", "/bin/curl"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .ok_or("curl is not installed. Install it with: apt install curl")?;
    let mut child = Command::new(curl)
        .args([
            "--silent",
            "--show-error",
            "--fail",
            "--max-time",
            "60",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--max-redirs",
            "0",
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            OSV_URL,
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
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
            "the vulnerability database did not answer: {}",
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

/// Packages that have known advisories: `(package, ids)`.
pub fn lookup(pkgs: &[Pkg]) -> Result<Vec<(Pkg, Vec<String>)>, String> {
    let mut out = Vec::new();
    for chunk in pkgs.chunks(500) {
        let ans = ask_osv(&query_body(chunk))?;
        let ids = parse_answer(&ans, chunk.len())
            .ok_or("the vulnerability database gave an answer Guard could not read")?;
        out.extend(
            chunk
                .iter()
                .cloned()
                .zip(ids)
                .filter(|(_, i)| !i.is_empty()),
        );
    }
    Ok(out)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(d) = path.parent() {
        std::fs::DirBuilder::new().recursive(true).create(d)?;
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))?;
    }
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(text.as_bytes()))?;
    std::fs::rename(&tmp, path)
}

/// Checks the folders and returns them if they are fine to watch.
pub fn validate(folders: &[String]) -> Result<Vec<String>, String> {
    if folders.is_empty() || folders.len() > 10 {
        return Err("Name between 1 and 10 project folders.".into());
    }
    for f in folders {
        let ok = f.starts_with('/')
            && f.len() <= 200
            && !f.contains("..")
            && !f.contains("//")
            && f.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b));
        if !ok || f == "/" {
            return Err(format!(
                "{} is not a plain full folder path such as /var/www/shop.",
                sanitize::clean(f)
            ));
        }
        if !Path::new(f).is_dir() {
            return Err(format!("{} is not a folder.", sanitize::clean(f)));
        }
    }
    Ok(folders.to_vec())
}

fn folders() -> Vec<String> {
    std::fs::read_to_string(Path::new(DIR).join("folders"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Lines `eco name version id` for the results.
fn render(found: &[(Pkg, Vec<String>)]) -> String {
    found
        .iter()
        .flat_map(|(p, ids)| {
            ids.iter()
                .map(move |i| format!("{} {} {} {}", p.eco, p.name, p.version, i))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Scans now. Returns the report text and the advisory lines that were not known before.
pub fn scan() -> Result<(String, Vec<String>), String> {
    let f = folders();
    if f.is_empty() {
        return Err(
            "Code watch is off. Turn it on first with: sudo guard codewatch on /path/to/project"
                .into(),
        );
    }
    let pkgs = collect(&f);
    if pkgs.is_empty() {
        return Ok(("No lock files were found in those folders (package-lock.json, requirements.txt with pinned versions, Cargo.lock or composer.lock).".into(), vec![]));
    }
    let found = lookup(&pkgs)?;
    let lines = render(&found);
    let old = std::fs::read_to_string(Path::new(DIR).join("known")).unwrap_or_default();
    let new: Vec<String> = lines
        .lines()
        .filter(|l| !old.lines().any(|o| o == *l))
        .map(str::to_owned)
        .collect();
    write_private(&Path::new(DIR).join("known"), &format!("{lines}\n"))
        .map_err(|e| e.to_string())?;
    write_private(
        &Path::new(DIR).join("last"),
        &format!("{} {}\n", now(), pkgs.len()),
    )
    .map_err(|e| e.to_string())?;
    let text = if found.is_empty() {
        format!(
            "Checked {} packages. None has a known vulnerability.",
            pkgs.len()
        )
    } else {
        let mut t = format!(
            "Checked {} packages. {} have known vulnerabilities:\n",
            pkgs.len(),
            found.len()
        );
        for (p, ids) in &found {
            t.push_str(&format!(
                "  - {} {} ({}): {}\n",
                sanitize::clean(&p.name),
                sanitize::clean(&p.version),
                p.eco,
                ids.join(", ")
            ));
        }
        t.push_str("Update those packages in your project. Look up an id at https://osv.dev/<id>. Guard changes nothing in your project.");
        t
    };
    Ok((text, new))
}

/// Used by `guard watch`: a scan at most once a day, returning an alert when something is new.
#[must_use]
pub fn due(alert_on: bool) -> Option<Alert> {
    if folders().is_empty() {
        return None;
    }
    let last: u64 = std::fs::read_to_string(Path::new(DIR).join("last"))
        .ok()
        .and_then(|t| t.split_whitespace().next().and_then(|x| x.parse().ok()))
        .unwrap_or(0);
    if now().saturating_sub(last) < SCAN_EVERY {
        return None;
    }
    let (_, new) = scan().ok()?;
    (alert_on && !new.is_empty()).then(|| Alert {
        title: "A package your project uses has a known vulnerability".into(),
        body: new
            .iter()
            .take(5)
            .map(|l| sanitize::clean(l))
            .collect::<Vec<_>>()
            .join(" | "),
    })
}

/// What is set up.
#[must_use]
pub fn status_text() -> String {
    let f = folders();
    if f.is_empty() {
        return "off\n".into();
    }
    let last = std::fs::read_to_string(Path::new(DIR).join("last")).unwrap_or_default();
    let mut it = last.split_whitespace();
    let (t, n) = (
        it.next().and_then(|x| x.parse::<u64>().ok()),
        it.next().unwrap_or("0"),
    );
    let known = std::fs::read_to_string(Path::new(DIR).join("known"))
        .unwrap_or_default()
        .lines()
        .count();
    format!(
        "on\nfolders {}\nlast {} ({} packages)\nknown {}\n",
        f.join(" "),
        t.map_or("never".into(), |t| crate::changes::age_words(
            now().saturating_sub(t)
        )),
        n,
        known
    )
}

/// `guard codewatch status | on <folder>... | off | scan`. Needs root.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let v: Vec<&str> = args.iter().map(String::as_str).collect();
    let r: Result<String, String> = match v.as_slice() {
        ["status"] => Ok(status_text()),
        ["on", f @ ..] => validate(&f.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).and_then(|f| {
            write_private(&Path::new(DIR).join("folders"), &format!("{}\n", f.join("\n"))).map_err(|e| e.to_string())?;
            let _ = std::fs::remove_file(Path::new(DIR).join("last"));
            Ok("Code watch is on. Guard will send only package names and versions to api.osv.dev, once a day. Run 'guard codewatch scan' to look now.".into())
        }),
        ["off"] => {
            let _ = std::fs::remove_dir_all(DIR);
            Ok("Code watch is off and its saved results are removed.".into())
        }
        ["scan"] => scan().map(|(t, _)| t),
        _ => anyhow::bail!("usage: guard codewatch status | on <project-folder>... | off | scan"),
    };
    match r {
        Ok(m) => {
            println!("{m}");
            Ok(0)
        }
        Err(e) => {
            println!("{e}");
            Ok(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_files_are_read() {
        let npm = r#"{"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.20"},"node_modules/a/node_modules/@s/b":{"version":"1.0.0"},"../x":{"link":true,"version":"9"}}}"#;
        assert_eq!(
            parse_npm(npm)
                .iter()
                .map(|p| format!("{}@{}", p.name, p.version))
                .collect::<Vec<_>>(),
            vec!["lodash@4.17.20", "@s/b@1.0.0"]
        );
        assert_eq!(
            parse_requirements(
                "Django==3.2.0  # web\nrequests[socks]==2.0\nflask>=1\n-r other.txt\n"
            )
            .len(),
            2
        );
        let cargo = "[[package]]\nname = \"mine\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        assert_eq!(
            parse_cargo(cargo),
            vec![Pkg {
                eco: "crates.io",
                name: "serde".into(),
                version: "1.0.1".into()
            }]
        );
        assert_eq!(
            parse_composer(r#"{"packages":[{"name":"a/b","version":"v1.2.3"}],"packages-dev":[]}"#)
                [0]
            .version,
            "1.2.3"
        );
    }

    #[test]
    fn odd_names_are_dropped_and_the_request_has_only_names_and_versions() {
        assert!(
            parse_requirements("evil;rm==1\nok==1.0\nbad name==1\n")
                .iter()
                .all(|p| p.name == "ok")
        );
        let body = query_body(&[Pkg {
            eco: "npm",
            name: "lodash".into(),
            version: "4.17.20".into(),
        }]);
        assert_eq!(
            body,
            r#"{"queries":[{"package":{"name":"lodash","ecosystem":"npm"},"version":"4.17.20"}]}"#
        );
    }

    #[test]
    fn answers_are_matched_by_position_and_odd_ones_refused() {
        let a =
            r#"{"results":[{},{"vulns":[{"id":"GHSA-xxxx-1","modified":"x"},{"id":"bad id!"}]}]}"#;
        assert_eq!(
            parse_answer(a, 2),
            Some(vec![vec![], vec!["GHSA-xxxx-1".to_owned()]])
        );
        assert!(parse_answer(a, 3).is_none() && parse_answer("nope", 1).is_none());
    }

    #[test]
    fn folders_are_checked() {
        assert!(
            validate(&[]).is_err()
                && validate(&["relative".into()]).is_err()
                && validate(&["/a/../b".into()]).is_err()
                && validate(&["/nonexistent-zz".into()]).is_err()
        );
        assert!(validate(&["/tmp".into()]).is_ok());
    }
}

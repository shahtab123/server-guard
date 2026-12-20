//! Leaked-key scan: runs TruffleHog (a separate program, AGPL-3.0) over folders you pick.
//!
//! TruffleHog is never linked into or bundled with Guard: the `trufflehog` add-on downloads one
//! pinned release, and this module runs it as its own process and reads its JSON output. The scan
//! sends no key anywhere: verification is off and the process runs without a network (`unshare
//! --net`). Live-key verification is a separate opt-in that is refused in offline mode. A found
//! secret is never printed or stored: only the detector's name, the file and the line are kept.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::addons::{TRUFFLEHOG_BIN, TRUFFLEHOG_VERSION};
use crate::sanitize;

const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const LIMIT: Duration = Duration::from_secs(300);
const MAX_FINDINGS: usize = 200;
const MAX_OUTPUT: usize = 20_000_000;

/// One thing TruffleHog found. Holds no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Found {
    /// Kind of key, for example `AWS` or `Github`.
    pub detector: String,
    /// File it was in.
    pub file: String,
    /// Line number, 0 if unknown.
    pub line: u64,
}

/// A scan result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scan {
    /// The folder scanned.
    pub folder: String,
    /// Findings, at most 200.
    pub found: Vec<Found>,
    /// Plain-word notes about what was or was not done.
    pub notes: Vec<String>,
}

/// Folders a scan may start in: only ones that exist on this server and hold files people use.
#[must_use]
pub fn candidates() -> Vec<String> {
    let mut v: Vec<String> = ["/var/www", "/srv", "/opt", "/root"]
        .iter()
        .filter(|p| Path::new(p).is_dir())
        .map(|p| (*p).to_owned())
        .collect();
    if let Ok(rd) = std::fs::read_dir("/home") {
        let mut homes: Vec<String> = rd
            .filter_map(Result::ok)
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.path().to_str().map(ToOwned::to_owned))
            .collect();
        homes.sort();
        v.extend(homes);
    }
    v
}

/// Reads TruffleHog's JSON lines. Only the detector name, file and line are kept: the secret
/// (`Raw`, `RawV2`, `Redacted`) is never looked at.
#[must_use]
pub fn parse_findings(out: &str) -> Vec<Found> {
    let mut v = Vec::new();
    for line in out.lines() {
        let Ok(j) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(det) = j.get("DetectorName").and_then(|d| d.as_str()) else {
            continue;
        };
        let data = &j["SourceMetadata"]["Data"];
        let src = data
            .get("Filesystem")
            .or_else(|| data.get("Git"))
            .unwrap_or(&serde_json::Value::Null);
        let file = src.get("file").and_then(|f| f.as_str()).unwrap_or("");
        let line_no = src
            .get("line")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        v.push(Found {
            detector: sanitize::clean(det).chars().take(60).collect(),
            file: sanitize::clean(file).chars().take(300).collect(),
            line: line_no,
        });
        if v.len() >= MAX_FINDINGS {
            break;
        }
    }
    v
}

/// The program and arguments for one scan. Kept apart so it can be tested without running anything.
#[must_use]
pub fn command_line(dir: &str, git: bool, as_root: bool, verify: bool) -> Vec<String> {
    let mut c: Vec<String> = Vec::new();
    if !verify {
        // No network at all, so no key can leave even if a detector tried.
        c.extend(["unshare", "--net"].map(String::from));
    }
    if !as_root {
        c.extend(
            [
                "setpriv",
                "--reuid=65534",
                "--regid=65534",
                "--clear-groups",
                "--no-new-privs",
            ]
            .map(String::from),
        );
    }
    c.push(TRUFFLEHOG_BIN.into());
    if git {
        c.extend(["git".to_owned(), format!("file://{dir}")]);
    } else {
        c.extend(["filesystem".to_owned(), dir.to_owned()]);
    }
    c.extend(["--json", "--no-update", "--no-color"].map(String::from));
    if !verify {
        c.push("--no-verification".into());
    }
    c
}

/// Scans one folder. `verify` asks each provider whether a found key still works, which sends the key to that provider.
pub fn scan(dir: &str, git: bool, as_root: bool, verify: bool) -> anyhow::Result<Scan> {
    if !crate::root::running_as_root() {
        anyhow::bail!("this needs sudo");
    }
    if !Path::new(TRUFFLEHOG_BIN).exists() {
        anyhow::bail!("the Leaked-key scan add-on is not installed. Add it on the Add-ons page.");
    }
    if !candidates().iter().any(|c| c == dir) {
        anyhow::bail!(
            "Guard only scans the folders it offers: web roots, /srv, /opt, /root and home folders."
        );
    }
    let mut notes = vec![format!(
        "Scanned with TruffleHog {TRUFFLEHOG_VERSION}, a separate program (AGPL-3.0). Guard shows the kind of key, the file and the line, never the key."
    )];
    let mut verify = verify;
    if verify && let Some(m) = crate::offline::refusal("send keys to a provider to check them") {
        notes.push(format!("{m} Live-key checking was switched off."));
        verify = false;
    }
    if verify {
        notes.push("Live-key checking was ON: every key found was sent to the provider it belongs to to ask whether it still works.".into());
    } else {
        notes.push("No key was sent anywhere: the scan ran without a network.".into());
    }
    if !as_root {
        notes.push(
            "It ran as an unprivileged user, so files only their owner can read were skipped."
                .into(),
        );
    }
    let argv = command_line(dir, git, as_root, verify);
    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        .env_clear()
        .env("PATH", SAFE_PATH)
        .env("HOME", "/tmp")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| anyhow::anyhow!("could not start the scan: {e}"))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("no output"))?;
    let reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut s = String::new();
        let mut buf = [0u8; 65536];
        while let Ok(n) = stdout.read(&mut buf) {
            if n == 0 || s.len() > MAX_OUTPUT {
                break;
            }
            s.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        s
    });
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if started.elapsed() > LIMIT => {
                let _ = child.kill();
                let _ = child.wait();
                notes.push("The scan took more than 5 minutes and was stopped; the list may be incomplete. Pick a smaller folder.".into());
                break;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(200)),
            Err(e) => anyhow::bail!("{e}"),
        }
    }
    let out = reader.join().unwrap_or_default();
    let found = parse_findings(&out);
    if found.len() >= MAX_FINDINGS {
        notes.push("Only the first 200 findings are listed.".into());
    }
    Ok(Scan {
        folder: dir.to_owned(),
        found,
        notes,
    })
}

/// `guard leakscan ...`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["list"] => {
            for c in candidates() {
                println!("{c}");
            }
            Ok(0)
        }
        ["run", dir, flags @ ..] => {
            let has = |f: &str| flags.contains(&f);
            match scan(dir, has("--git"), has("--as-root"), has("--verify")) {
                Ok(r) => {
                    println!("{}", serde_json::to_string(&r)?);
                    Ok(0)
                }
                Err(e) => {
                    println!("{e}");
                    Ok(1)
                }
            }
        }
        _ => anyhow::bail!(
            "usage: guard leakscan list | run <folder> [--git] [--as-root] [--verify]"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_kind_file_and_line_are_kept_and_the_secret_never_is() {
        let out = r#"{"SourceMetadata":{"Data":{"Filesystem":{"file":"/var/www/app/.env","line":3}}},"DetectorName":"AWS","Verified":false,"Raw":"AKIAFAKEFAKEFAKEFAKE","RawV2":"AKIAFAKEFAKEFAKEFAKEsecretsecret","Redacted":"AKIAFAKE..."}
not json at all
{"SourceMetadata":{"Data":{"Git":{"file":"a.txt","line":9,"commit":"abc"}}},"DetectorName":"Github\u001b[31m","Raw":"ghp_FAKE"}
{"level":"info","msg":"done"}"#;
        let f = parse_findings(out);
        assert_eq!(f.len(), 2);
        assert_eq!(
            f[0],
            Found {
                detector: "AWS".into(),
                file: "/var/www/app/.env".into(),
                line: 3
            }
        );
        let all = format!("{f:?}");
        assert!(
            !all.contains("AKIA") && !all.contains("ghp_") && !all.contains("secret"),
            "{all}"
        );
        assert!(!f[1].detector.contains('\u{1b}'));
    }

    #[test]
    fn a_scan_has_no_network_and_no_verification_unless_asked() {
        let c = command_line("/var/www", false, false, false);
        let line = c.join(" ");
        assert!(
            line.starts_with("unshare --net setpriv --reuid=65534"),
            "{line}"
        );
        assert!(
            line.contains("--no-verification") && line.contains("--no-update"),
            "{line}"
        );
        assert!(line.contains("filesystem /var/www"), "{line}");
        let root = command_line("/root", true, true, false).join(" ");
        assert!(
            root.starts_with("unshare --net ") && !root.contains("setpriv"),
            "{root}"
        );
        assert!(root.contains("git file:///root"), "{root}");
        let v = command_line("/srv", false, false, true).join(" ");
        assert!(
            !v.contains("unshare") && !v.contains("--no-verification"),
            "{v}"
        );
    }
}

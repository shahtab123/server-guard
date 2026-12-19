//! `guard updatecheck`: an opt-in notice when a newer Guard release exists. Guard never updates itself.
//!
//! Off by default. When on, once a week Guard fetches one tiny text file (just a version number such as
//! `1.4.2`) from the address the owner chose, with `curl`. Nothing about this server is sent besides what any
//! web request carries. Guard never downloads or installs the new version; it only tells you.

use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::alerts::Alert;
use crate::sanitize;

/// Settings and the last answer.
pub const DIR: &str = "/var/lib/guard/updatecheck";
/// Guard's own version.
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");
const EVERY: u64 = 7 * 24 * 3600;

/// `1.2.3` as numbers, or `None` for anything else.
#[must_use]
pub fn parse_version(s: &str) -> Option<(u32, u32, u32)> {
    let mut it = s.trim().trim_start_matches('v').split('.');
    let v = (
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
    );
    it.next().is_none().then_some(v)
}

/// Whether `latest` is newer than `current`.
#[must_use]
pub fn is_newer(latest: &str, current: &str) -> bool {
    matches!((parse_version(latest), parse_version(current)), (Some(l), Some(c)) if l > c)
}

/// Only https addresses made of plain characters.
pub fn validate_url(u: &str) -> Result<(), String> {
    let ok = u.starts_with("https://")
        && u.len() <= 200
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/:._-?=&%~+".contains(&b))
        && !u.contains("..")
        && u.matches("://").count() == 1;
    if ok {
        Ok(())
    } else {
        Err("The address must start with https:// and contain only plain letters, digits and / : . _ - ? = & % ~ +".into())
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn write_private(name: &str, text: &str) -> std::io::Result<()> {
    let dir = Path::new(DIR);
    std::fs::DirBuilder::new().recursive(true).create(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let (path, tmp) = (dir.join(name), dir.join(format!("{name}.tmp")));
    let _ = std::fs::remove_file(&tmp);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(text.as_bytes()))?;
    std::fs::rename(tmp, path)
}

fn url() -> Option<String> {
    std::fs::read_to_string(Path::new(DIR).join("url"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|u| validate_url(u).is_ok())
}

fn fetch(url: &str) -> Result<String, String> {
    if let Some(m) = crate::offline::refusal("look for a newer version") {
        return Err(m);
    }
    let curl = ["/usr/bin/curl", "/bin/curl"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .ok_or("curl is not installed. Install it with: apt install curl")?;
    let out = Command::new(curl)
        .args([
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            "--max-redirs",
            "3",
            "--max-filesize",
            "1000",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--max-time",
            "20",
            url,
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "could not reach the release address: {}",
            sanitize::clean(
                String::from_utf8_lossy(&out.stderr)
                    .lines()
                    .next()
                    .unwrap_or("")
            )
        ));
    }
    let body = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    parse_version(&body)
        .map(|_| body.trim_start_matches('v').to_owned())
        .ok_or_else(|| {
            "the release address did not answer with a plain version number such as 1.4.2".into()
        })
}

/// Looks now. Returns the message and whether a newer version exists.
pub fn check_now() -> Result<(String, bool), String> {
    let u = url().ok_or("The version notice is off. Turn it on with: sudo guard updatecheck on <https address of the version file>")?;
    let latest = fetch(&u)?;
    write_private("last", &format!("{} {latest}\n", now())).map_err(|e| e.to_string())?;
    if is_newer(&latest, CURRENT) {
        Ok((
            format!(
                "A newer Guard exists: {latest} (you have {CURRENT}). Guard does not update itself: download it, check its checksum, and replace the program file."
            ),
            true,
        ))
    } else {
        Ok((format!("You have the newest Guard ({CURRENT})."), false))
    }
}

/// Used by `guard watch`: a check at most once a week, and an alert only when the newest version changed to one you do not have.
#[must_use]
pub fn due(alert_on: bool) -> Option<Alert> {
    url()?;
    let last = std::fs::read_to_string(Path::new(DIR).join("last")).unwrap_or_default();
    let mut it = last.split_whitespace();
    let (t, seen) = (
        it.next().and_then(|x| x.parse::<u64>().ok()).unwrap_or(0),
        it.next().unwrap_or("").to_owned(),
    );
    if now().saturating_sub(t) < EVERY {
        return None;
    }
    let (_, newer) = check_now().ok()?;
    let latest = std::fs::read_to_string(Path::new(DIR).join("last"))
        .ok()?
        .split_whitespace()
        .nth(1)?
        .to_owned();
    (alert_on && newer && latest != seen).then(|| Alert { title: "A newer Guard is available".into(), body: format!("Version {latest} is out (you have {CURRENT}). Guard does not update itself; download and check it yourself.") })
}

/// What is set up.
#[must_use]
pub fn status_text() -> String {
    let Some(u) = url() else {
        return format!("off\nversion {CURRENT}\n");
    };
    let last = std::fs::read_to_string(Path::new(DIR).join("last")).unwrap_or_default();
    let mut it = last.split_whitespace();
    let (t, latest) = (
        it.next().and_then(|x| x.parse::<u64>().ok()),
        it.next().unwrap_or("unknown"),
    );
    format!(
        "on\nversion {CURRENT}\naddress {u}\nlast {}\nnewest {latest}\n",
        t.map_or("never".into(), |t| crate::changes::age_words(
            now().saturating_sub(t)
        ))
    )
}

/// `guard updatecheck status | on <https-address> | off | now`. Needs root.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let v: Vec<&str> = args.iter().map(String::as_str).collect();
    let r: Result<String, String> = match v.as_slice() {
        ["status"] => Ok(status_text()),
        ["on", u] => validate_url(u).and_then(|()| {
            write_private("url", &format!("{u}\n")).map_err(|e| e.to_string())?;
            let _ = std::fs::remove_file(Path::new(DIR).join("last"));
            Ok(format!("The version notice is on. Once a week Guard fetches {u} (a version number only). Run 'guard updatecheck now' to look now."))
        }),
        ["off"] => {
            let _ = std::fs::remove_dir_all(DIR);
            Ok("The version notice is off.".into())
        }
        ["now"] => check_now().map(|(m, _)| m),
        _ => anyhow::bail!("usage: guard updatecheck status | on <https-address> | off | now"),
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
    fn versions_compare_as_numbers() {
        assert!(
            is_newer("1.10.0", "1.9.9")
                && is_newer("v2.0.0", "1.99.99")
                && !is_newer("1.0.0", "1.0.0")
                && !is_newer("0.9.0", "1.0.0")
        );
        assert!(
            !is_newer("junk", "1.0.0")
                && !is_newer("1.0", "0.1.0")
                && parse_version("1.2.3.4").is_none()
                && parse_version("<html>").is_none()
        );
    }

    #[test]
    fn only_plain_https_addresses_are_taken() {
        assert!(validate_url("https://example.org/guard/VERSION").is_ok());
        for bad in [
            "http://example.org/v",
            "file:///etc/passwd",
            "https://a.org/../x",
            "https://a.org/v;rm",
            "https://a.org/ v",
            "https://a.org/https://b.org",
        ] {
            assert!(validate_url(bad).is_err(), "{bad}");
        }
    }
}

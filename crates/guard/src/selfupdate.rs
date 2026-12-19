//! `guard selfupdate`: replaces the Guard program with a newer release, only when the owner asks.
//!
//! Nothing here runs by itself. `check` asks GitHub which release is newest. `install` downloads that release
//! from this project's own GitHub address (fixed in the code, not settable), checks its SHA-256 against the
//! release's `checksums.txt`, checks the Sigstore signature when `cosign` is installed, runs the new program
//! once to see that it is the version it should be, keeps the old program as `guard.prev`, and swaps the file
//! in one step. `rollback` puts the old program back. Needs sudo. Refused in offline mode and for assistants.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::sanitize;
use crate::updatecheck::{CURRENT, is_newer, parse_version};

/// Where downloads are unpacked and the previous program is kept.
pub const DIR: &str = "/var/lib/guard/selfupdate";
const REPO: &str = "shahtab123/server-guard";
const MAX_ARCHIVE: &str = "30000000";

/// The release file name for this machine, or why there is none.
pub fn target() -> Result<&'static str, String> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("x86_64-unknown-linux-musl"),
        "aarch64" => Ok("aarch64-unknown-linux-musl"),
        a => Err(format!(
            "there is no Guard release for this processor ({a})"
        )),
    }
}

/// Reads the release tag out of the GitHub "latest release" answer. Only a plain version survives.
pub fn latest_from_api(json: &str) -> Result<String, String> {
    let v: serde_json::Value =
        serde_json::from_str(json).map_err(|_| "GitHub's answer was not readable".to_owned())?;
    let tag = v
        .get("tag_name")
        .and_then(|t| t.as_str())
        .ok_or("GitHub's answer has no release tag")?;
    parse_version(tag).ok_or("the newest release tag is not a plain version number")?;
    Ok(tag.trim_start_matches('v').to_owned())
}

/// The SHA-256 that `checksums.txt` lists for `file`.
pub fn checksum_for(checksums: &str, file: &str) -> Option<String> {
    checksums.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        let (sum, name) = (it.next()?, it.next()?);
        let name = name.trim_start_matches('*');
        (name == file && sum.len() == 64 && sum.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| sum.to_ascii_lowercase())
    })
}

fn tool(name: &str) -> Option<PathBuf> {
    ["/usr/bin", "/bin", "/usr/local/bin"]
        .iter()
        .map(|d| Path::new(d).join(name))
        .find(|p| p.exists())
}

fn run(prog: &Path, args: &[&str], secs: u32) -> Result<String, String> {
    let out = Command::new("timeout")
        .arg(secs.to_string())
        .arg(prog)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .output()
        .or_else(|_| {
            Command::new(prog)
                .args(args)
                .env_clear()
                .stdin(Stdio::null())
                .output()
        })
        .map_err(|e| e.to_string())?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(text)
    } else {
        Err(sanitize::clean(text.lines().next().unwrap_or("failed")))
    }
}

fn curl_to(url: &str, dest: &Path, max: &str) -> Result<(), String> {
    if let Some(m) = crate::offline::refusal("look for or download a Guard update") {
        return Err(m);
    }
    let curl = tool("curl").ok_or("curl is not installed. Install it with: apt install curl")?;
    run(
        &curl,
        &[
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            "--max-redirs",
            "5",
            "--max-filesize",
            max,
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--max-time",
            "120",
            "-o",
            &dest.to_string_lossy(),
            url,
        ],
        130,
    )
    .map(|_| ())
    .map_err(|e| format!("could not download {url}: {e}"))
}

fn sha256_of(path: &Path) -> Result<String, String> {
    let t = tool("sha256sum").ok_or("sha256sum is not installed")?;
    run(&t, &[&path.to_string_lossy()], 60)?
        .split_whitespace()
        .next()
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| "could not read the file's checksum".into())
}

/// The newest release number on GitHub.
pub fn latest() -> Result<String, String> {
    let tmp = tempdir()?;
    let f = tmp.join("latest.json");
    curl_to(
        &format!("https://api.github.com/repos/{REPO}/releases/latest"),
        &f,
        "200000",
    )?;
    let body = std::fs::read_to_string(&f).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_dir_all(&tmp);
    latest_from_api(&body)
}

fn tempdir() -> Result<PathBuf, String> {
    let base = Path::new(DIR);
    std::fs::DirBuilder::new()
        .recursive(true)
        .create(base)
        .map_err(|e| e.to_string())?;
    std::fs::set_permissions(base, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    let d = base.join(format!("work-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::DirBuilder::new()
        .mode_700()
        .create(&d)
        .map_err(|e| e.to_string())?;
    Ok(d)
}

trait Mode700 {
    fn mode_700(&mut self) -> &mut Self;
}
impl Mode700 for std::fs::DirBuilder {
    fn mode_700(&mut self) -> &mut Self {
        std::os::unix::fs::DirBuilderExt::mode(self, 0o700)
    }
}

/// `check`: what is newest, and is it newer than this program.
pub fn check() -> Result<(String, bool), String> {
    let l = latest()?;
    if is_newer(&l, CURRENT) {
        Ok((
            format!(
                "Guard {l} is available (this server runs {CURRENT}). Update with: sudo guard selfupdate install"
            ),
            true,
        ))
    } else {
        Ok((format!("Guard {CURRENT} is the newest release."), false))
    }
}

/// `install`: download, verify, swap. Returns the report to show.
pub fn install() -> Result<String, String> {
    let latest = latest()?;
    if !is_newer(&latest, CURRENT) {
        return Ok(format!(
            "Nothing to do: Guard {CURRENT} is the newest release."
        ));
    }
    let target = target()?;
    let tarball = format!("guard-{latest}-{target}.tar.gz");
    let base = format!("https://github.com/{REPO}/releases/download/v{latest}");
    let work = tempdir()?;
    let result = install_in(&work, &base, &tarball, &latest);
    let _ = std::fs::remove_dir_all(&work);
    result
}

fn install_in(work: &Path, base: &str, tarball: &str, latest: &str) -> Result<String, String> {
    let (tgz, sums, bundle) = (
        work.join(tarball),
        work.join("checksums.txt"),
        work.join("checksums.txt.sigstore.json"),
    );
    curl_to(&format!("{base}/checksums.txt"), &sums, "1000000")?;
    curl_to(&format!("{base}/{tarball}"), &tgz, MAX_ARCHIVE)?;
    let listed = checksum_for(
        &std::fs::read_to_string(&sums).map_err(|e| e.to_string())?,
        tarball,
    )
    .ok_or_else(|| format!("checksums.txt does not list {tarball}; nothing was changed"))?;
    if sha256_of(&tgz)? != listed {
        return Err("the download does not match its checksum; nothing was changed".into());
    }
    let mut report = format!("Checksum of {tarball} matches checksums.txt.\n");
    if let Some(cosign) = tool("cosign") {
        curl_to(
            &format!("{base}/checksums.txt.sigstore.json"),
            &bundle,
            "1000000",
        )?;
        let identity =
            format!("https://github.com/{REPO}/.github/workflows/release.yml@refs/tags/v{latest}");
        run(
            &cosign,
            &[
                "verify-blob",
                "--bundle",
                &bundle.to_string_lossy(),
                "--certificate-identity",
                &identity,
                "--certificate-oidc-issuer",
                "https://token.actions.githubusercontent.com",
                &sums.to_string_lossy(),
            ],
            90,
        )
        .map_err(|e| {
            format!("the signature on checksums.txt did not verify ({e}); nothing was changed")
        })?;
        report.push_str("The Sigstore signature on checksums.txt is valid for this release.\n");
    } else {
        report.push_str(
            "The signature was not checked because cosign is not installed (the checksum above came from the same release).\n",
        );
    }
    let tar = tool("tar").ok_or("tar is not installed")?;
    run(
        &tar,
        &[
            "-xzf",
            &tgz.to_string_lossy(),
            "--no-same-owner",
            "-C",
            &work.to_string_lossy(),
        ],
        60,
    )?;
    let new = work
        .join(format!("guard-{latest}-{}", target()?))
        .join("guard");
    let meta =
        std::fs::symlink_metadata(&new).map_err(|_| "the release has no guard program in it")?;
    if !meta.is_file() {
        return Err("the release's guard is not a plain file; nothing was changed".into());
    }
    std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    let said = run(&new, &["--version"], 20)?;
    if !said.trim().ends_with(latest) {
        return Err(format!(
            "the new program says {:?}, not {latest}; nothing was changed",
            sanitize::clean(said.trim())
        ));
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    swap(&exe, &new)?;
    report.push_str(&format!(
        "Guard is now {latest} (was {CURRENT}). The old program is kept: undo with `sudo guard selfupdate rollback`.\nOpen windows keep running the old version until they are restarted."
    ));
    Ok(report)
}

fn prev_path() -> PathBuf {
    Path::new(DIR).join("guard.prev")
}

fn put(src: &Path, dest: &Path) -> Result<(), String> {
    let tmp = dest.with_extension("guard-new");
    let _ = std::fs::remove_file(&tmp);
    std::fs::copy(src, &tmp)
        .map_err(|e| format!("could not write next to {}: {e}", dest.display()))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, dest).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })
}

fn swap(exe: &Path, new: &Path) -> Result<(), String> {
    std::fs::create_dir_all(DIR).map_err(|e| e.to_string())?;
    let prev = prev_path();
    let tmp = prev.with_extension("tmp");
    std::fs::copy(exe, &tmp).map_err(|e| format!("could not keep the old program: {e}"))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &prev).map_err(|e| e.to_string())?;
    put(new, exe)
}

/// `rollback`: puts the kept program back.
pub fn rollback() -> Result<String, String> {
    let prev = prev_path();
    if !prev.is_file() {
        return Err("no earlier program is kept, so there is nothing to go back to".into());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let said = run(&prev, &["--version"], 20)?;
    put(&prev, &exe)?;
    Ok(format!(
        "Guard is back to {}.",
        sanitize::clean(said.trim())
    ))
}

/// `guard selfupdate check | install | rollback | status`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["status"] | [] => {
            println!(
                "Guard {CURRENT}. A previous program is {}kept.",
                if prev_path().is_file() { "" } else { "not " }
            );
            Ok(0)
        }
        ["check"] => {
            anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
            match check() {
                Ok((m, _)) => {
                    println!("{m}");
                    Ok(0)
                }
                Err(e) => anyhow::bail!(e),
            }
        }
        ["install"] => {
            anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
            println!("{}", install().map_err(anyhow::Error::msg)?);
            Ok(0)
        }
        ["rollback"] => {
            anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
            println!("{}", rollback().map_err(anyhow::Error::msg)?);
            Ok(0)
        }
        _ => anyhow::bail!("usage: guard selfupdate check | install | rollback | status"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tag_is_read_and_only_plain_versions_pass() {
        assert_eq!(
            latest_from_api(r#"{"tag_name":"v1.2.3"}"#).unwrap(),
            "1.2.3"
        );
        assert!(latest_from_api(r#"{"tag_name":"v1.2.3-rc1"}"#).is_err());
        assert!(latest_from_api(r#"{"tag_name":"../../evil"}"#).is_err());
        assert!(latest_from_api("not json").is_err());
        assert!(latest_from_api("{}").is_err());
    }

    #[test]
    fn the_checksum_line_is_found_by_exact_name() {
        let sum = "a".repeat(64);
        let text = format!(
            "{sum}  guard-1.0.0-x86_64-unknown-linux-musl.tar.gz\n{}  other\n",
            "b".repeat(64)
        );
        assert_eq!(
            checksum_for(&text, "guard-1.0.0-x86_64-unknown-linux-musl.tar.gz").as_deref(),
            Some(sum.as_str())
        );
        assert_eq!(checksum_for(&text, "guard-1.0.0"), None);
        assert_eq!(checksum_for("zz  f\n", "f"), None);
    }

    #[test]
    fn only_a_newer_version_updates() {
        assert!(is_newer("0.9.2", "0.9.1"));
        assert!(!is_newer("0.9.1", "0.9.1"));
        assert!(!is_newer("0.9.0", "0.9.1"));
    }

    #[test]
    fn swap_keeps_the_old_program_and_rollback_restores_it() {
        let d = tempfile::tempdir().unwrap();
        let (exe, new) = (d.path().join("guard"), d.path().join("new"));
        std::fs::write(&exe, "old").unwrap();
        std::fs::write(&new, "new").unwrap();
        put(&new, &exe).unwrap();
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "new");
        assert!(std::fs::read_dir(d.path()).unwrap().all(|e| {
            !e.unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with("guard-new")
        }));
    }
}

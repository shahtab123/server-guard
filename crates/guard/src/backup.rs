//! `guard backup`: encrypted backups with restic, and a test restore that proves they can really be read back.
//!
//! The backup goes to a folder on this machine (a second disk or a mounted share). Nothing is sent anywhere else.
//! The repository password is made here, kept in a root-only file, and never printed. A backup that was never
//! restored is a hope, not a backup, so `guard backup test` restores a real file and compares it with the original.

use std::io::Read as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::sanitize;

/// Where Guard keeps the settings, the password, the cache and the last results.
pub const DIR: &str = "/var/lib/guard/backup";
const RESTIC: &str = "/usr/bin/restic";
const UNIT_SERVICE: &str = "/etc/systemd/system/guard-backup.service";
const UNIT_TIMER: &str = "/etc/systemd/system/guard-backup.timer";
/// A test restore older than this is repeated by the daily job.
const TEST_EVERY_SECS: u64 = 7 * 24 * 3600;

/// What was set up.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Config {
    /// The backup folder.
    pub repo: String,
    /// What is backed up.
    pub sources: Vec<String>,
}

fn plain_path(p: &str) -> bool {
    p.starts_with('/')
        && p.len() <= 200
        && !p.contains("..")
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b))
        && !p.contains("//")
}

/// Checks the choices and says what is wrong in plain words.
pub fn validate(repo: &str, sources: &[String]) -> Result<Config, String> {
    if !plain_path(repo) || repo == "/" {
        return Err("The backup folder must be a full path such as /mnt/backup/guard (letters, digits and _ . - / only).".into());
    }
    if sources.is_empty() || sources.len() > 10 {
        return Err("Name between 1 and 10 things to back up.".into());
    }
    for s in sources {
        if !plain_path(s) {
            return Err(format!("{} is not a plain full path.", sanitize::clean(s)));
        }
        let (s_in_repo, repo_in_s) = (
            s == repo || s.starts_with(&format!("{repo}/")),
            repo == "/" || repo.starts_with(&format!("{}/", s.trim_end_matches('/'))) || repo == s,
        );
        if s_in_repo || repo_in_s {
            return Err(format!(
                "{} and the backup folder overlap: a backup must not be stored inside what it backs up.",
                sanitize::clean(s)
            ));
        }
        if matches!(s.as_str(), "/proc" | "/sys" | "/dev" | "/run") {
            return Err(format!("{} is not real data and cannot be backed up.", s));
        }
    }
    Ok(Config {
        repo: repo.to_owned(),
        sources: sources.to_vec(),
    })
}

fn render(c: &Config) -> String {
    format!(
        "repo={}\n{}",
        c.repo,
        c.sources
            .iter()
            .map(|s| format!("source={s}\n"))
            .collect::<String>()
    )
}

/// Reads the settings file text back.
pub fn parse(text: &str) -> Option<Config> {
    let mut repo = None;
    let mut sources = Vec::new();
    for l in text.lines() {
        match l.split_once('=') {
            Some(("repo", v)) => repo = Some(v.to_owned()),
            Some(("source", v)) => sources.push(v.to_owned()),
            _ => {}
        }
    }
    validate(&repo?, &sources).ok()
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
        .and_then(|mut f| std::io::Write::write_all(&mut f, text.as_bytes()))?;
    std::fs::rename(&tmp, path)
}

fn file(name: &str) -> PathBuf {
    Path::new(DIR).join(name)
}

fn read_config() -> Option<Config> {
    parse(&std::fs::read_to_string(file("config")).ok()?)
}

fn new_password() -> std::io::Result<String> {
    let mut b = [0_u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Runs restic with the password in a file, never on a command line. Returns (success, output).
fn restic(cfg: &Config, args: &[&str], secs: u64) -> (bool, String) {
    let mut cmd = Command::new(RESTIC);
    cmd.args(args)
        .arg("--cache-dir")
        .arg(file("cache"))
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("HOME", "/root")
        .env("RESTIC_REPOSITORY", &cfg.repo)
        .env("RESTIC_PASSWORD_FILE", file("password"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let Ok(mut child) = cmd.spawn() else {
        return (
            false,
            "restic is not installed. Install the Backups add-on first.".into(),
        );
    };
    let start = std::time::Instant::now();
    let out_handle = child.stdout.take().map(|mut o| {
        std::thread::spawn(move || {
            let mut v = Vec::new();
            let _ = o.by_ref().take(1 << 26).read_to_end(&mut v);
            v
        })
    });
    let err_handle = child.stderr.take().map(|mut o| {
        std::thread::spawn(move || {
            let mut v = Vec::new();
            let _ = o.by_ref().take(1 << 20).read_to_end(&mut v);
            v
        })
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if start.elapsed() > Duration::from_secs(secs) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(_) => break None,
        }
    };
    let out = out_handle.and_then(|h| h.join().ok()).unwrap_or_default();
    let err = err_handle.and_then(|h| h.join().ok()).unwrap_or_default();
    let mut text = String::from_utf8_lossy(&out).into_owned();
    if !err.is_empty() {
        text.push_str(&String::from_utf8_lossy(&err));
    }
    match status {
        Some(s) => (s.success(), text),
        None => (
            false,
            format!("restic took longer than {secs} seconds and was stopped"),
        ),
    }
}

fn note(kind: &str, ok: bool, msg: &str) {
    let line = format!(
        "{kind}\t{}\t{}\t{}\n",
        now(),
        if ok { "ok" } else { "fail" },
        sanitize::clean(msg)
            .replace(['\t', '\n'], " ")
            .chars()
            .take(200)
            .collect::<String>()
    );
    let old = std::fs::read_to_string(file("last")).unwrap_or_default();
    let mut keep: Vec<&str> = old
        .lines()
        .filter(|l| !l.starts_with(&format!("{kind}\t")))
        .collect();
    let owned = line.trim_end().to_owned();
    keep.push(&owned);
    let _ = write_private(&file("last"), &format!("{}\n", keep.join("\n")));
    let hist = Path::new("/var/lib/guard/addons/history.log");
    crate::chain::append(
        hist,
        &format!(
            "{}  backup {kind}: {}",
            crate::rescue::format_unix(now()),
            if ok { "ok" } else { "FAILED" }
        ),
    );
}

/// Makes the repository and the settings.
pub fn setup(repo: &str, sources: &[String]) -> Result<String, String> {
    let cfg = validate(repo, sources)?;
    if file("config").exists() {
        return Err("Backups are already set up. Remove /var/lib/guard/backup first if you really want to start over (the old backups stay where they are).".into());
    }
    for s in &cfg.sources {
        if !Path::new(s).exists() {
            return Err(format!("{} does not exist.", sanitize::clean(s)));
        }
    }
    std::fs::create_dir_all(&cfg.repo).map_err(|e| format!("cannot use {}: {e}", cfg.repo))?;
    std::fs::set_permissions(&cfg.repo, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    write_private(
        &file("password"),
        &format!("{}\n", new_password().map_err(|e| e.to_string())?),
    )
    .map_err(|e| e.to_string())?;
    let (ok, out) = restic(&cfg, &["init"], 120);
    if !ok {
        let _ = std::fs::remove_file(file("password"));
        return Err(format!(
            "restic could not create the backup folder: {}",
            sanitize::clean(out.trim())
        ));
    }
    write_private(&file("config"), &render(&cfg)).map_err(|e| e.to_string())?;
    Ok(format!(
        "Backups are set up. They go to {} and are encrypted with a password kept only in {}/password (root only). Without that password the backups cannot be read, so keep a copy of it somewhere that is not this server.",
        cfg.repo, DIR
    ))
}

/// Backs up now.
pub fn run() -> Result<String, String> {
    let cfg = read_config().ok_or("Backups are not set up yet.")?;
    let mut args = vec!["backup", "--one-file-system", "--tag", "guard"];
    args.extend(cfg.sources.iter().map(String::as_str));
    let (ok, out) = restic(&cfg, &args, 3600);
    let last = out
        .lines()
        .rev()
        .find(|l| l.starts_with("snapshot") || l.contains("Fatal") || l.contains("error"))
        .unwrap_or("")
        .to_owned();
    note("backup", ok, &last);
    if ok {
        Ok(format!("Backup finished. {}", sanitize::clean(&last)))
    } else {
        Err(format!(
            "Backup failed: {}",
            sanitize::clean(out.trim().lines().last().unwrap_or("no details"))
        ))
    }
}

/// File paths from `restic ls --json` output that are good to test with: ordinary, small, plain names.
#[must_use]
pub fn test_candidates(ls_json: &str) -> Vec<String> {
    ls_json
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v.get("type").and_then(|t| t.as_str()) == Some("file"))
        .filter_map(|v| {
            let size = v.get("size")?.as_u64()?;
            let path = v.get("path")?.as_str()?.to_owned();
            (size > 0
                && size <= 5_000_000
                && !path.contains(['*', '?', '[', '\\'])
                && plain_path(&path))
            .then_some(path)
        })
        .take(30)
        .collect()
}

/// Restores a real file from the newest backup and compares it with the original, then reads a sample of the stored data.
pub fn test() -> Result<String, String> {
    let cfg = read_config().ok_or("Backups are not set up yet.")?;
    let (ok, ls) = restic(&cfg, &["ls", "--json", "--recursive", "latest"], 600);
    if !ok {
        note("test", false, "could not list the newest backup");
        return Err(format!(
            "Could not read the newest backup: {}",
            sanitize::clean(ls.trim().lines().last().unwrap_or(""))
        ));
    }
    let target = file("restore-test");
    let mut proven = None;
    for path in test_candidates(&ls) {
        let _ = std::fs::remove_dir_all(&target);
        let (ok, _) = restic(
            &cfg,
            &[
                "restore",
                "latest",
                "--target",
                &target.to_string_lossy(),
                "--include",
                &path,
            ],
            300,
        );
        let restored = target.join(path.trim_start_matches('/'));
        let (Ok(a), Ok(b)) = (std::fs::read(&restored), std::fs::read(&path)) else {
            if ok {
                continue;
            }
            let _ = std::fs::remove_dir_all(&target);
            note("test", false, "restore failed");
            return Err("The test restore failed: restic could not restore a file.".into());
        };
        if a == b {
            proven = Some(path);
            break;
        }
    }
    let _ = std::fs::remove_dir_all(&target);
    let Some(path) = proven else {
        note("test", false, "no file could be restored and matched");
        return Err("No file from the newest backup could be restored and matched with the original (files may have changed since the backup, or it holds no small files). Back up again and retest.".into());
    };
    let (ok, out) = restic(&cfg, &["check", "--read-data-subset=5%"], 1800);
    if !ok {
        note("test", false, "stored data failed its check");
        return Err(format!(
            "The restore worked but the stored data failed its check: {}",
            sanitize::clean(out.trim().lines().last().unwrap_or(""))
        ));
    }
    note("test", true, &path);
    Ok(format!(
        "Test restore passed: {} came back identical, and a sample of the stored data checked out.",
        sanitize::clean(&path)
    ))
}

/// What the last runs said.
#[must_use]
pub fn status_text() -> String {
    let Some(cfg) = read_config() else {
        return "not set up\n".into();
    };
    let mut s = format!("repo {}\nsources {}\n", cfg.repo, cfg.sources.join(" "));
    let last = std::fs::read_to_string(file("last")).unwrap_or_default();
    for kind in ["backup", "test"] {
        match last.lines().find_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            (f.first() == Some(&kind) && f.len() >= 3).then(|| {
                (
                    f[1].parse::<u64>().unwrap_or(0),
                    f[2].to_owned(),
                    f.get(3).copied().unwrap_or("").to_owned(),
                )
            })
        }) {
            Some((t, res, msg)) => s.push_str(&format!(
                "{kind} {} {} {}\n",
                crate::changes::age_words(now().saturating_sub(t)),
                res,
                msg
            )),
            None => s.push_str(&format!("{kind} never\n")),
        }
    }
    s.push_str(if Path::new(UNIT_TIMER).exists() {
        "schedule on\n"
    } else {
        "schedule off\n"
    });
    s
}

/// Used by the daily timer: back up, and test when the last test is old.
pub fn auto() -> Result<String, String> {
    let mut msg = run()?;
    let last = std::fs::read_to_string(file("last")).unwrap_or_default();
    let test_age = last.lines().find_map(|l| {
        let f: Vec<&str> = l.split('\t').collect();
        (f.first() == Some(&"test") && f.get(2) == Some(&"ok"))
            .then(|| f[1].parse::<u64>().unwrap_or(0))
    });
    if test_age.is_none_or(|t| now().saturating_sub(t) > TEST_EVERY_SECS) {
        msg.push('\n');
        msg.push_str(&test()?);
    }
    Ok(msg)
}

fn systemctl(args: &[&str]) -> Result<(), String> {
    let o = Command::new("systemctl")
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()
        .map_err(|e| e.to_string())?;
    if o.status.success() {
        Ok(())
    } else {
        Err(format!(
            "systemctl {} failed: {}",
            args.join(" "),
            sanitize::clean(String::from_utf8_lossy(&o.stderr).trim())
        ))
    }
}

/// Turns the daily backup on or off.
pub fn schedule(on: bool) -> Result<String, String> {
    if !Path::new("/run/systemd/system").exists() {
        return Err("This server does not run systemd, so Guard cannot schedule it. Run sudo guard backup auto from your own cron.".into());
    }
    if on {
        read_config().ok_or("Set up backups first.")?;
        let exe = std::env::current_exe()
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .into_owned();
        crate::watchsvc::plain_path(&exe)?;
        std::fs::write(UNIT_SERVICE, format!("[Unit]\nDescription=OwnInternet Guard backup\n\n[Service]\nType=oneshot\nExecStart={exe} backup auto\nNoNewPrivileges=yes\nPrivateTmp=yes\n")).map_err(|e| e.to_string())?;
        std::fs::write(UNIT_TIMER, "[Unit]\nDescription=Daily OwnInternet Guard backup\n\n[Timer]\nOnCalendar=*-*-* 03:30:00\nRandomizedDelaySec=30min\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n").map_err(|e| e.to_string())?;
        systemctl(&["daemon-reload"])?;
        systemctl(&["enable", "--now", "guard-backup.timer"])?;
        Ok("A backup now runs every night, and a test restore runs once a week.".into())
    } else {
        let _ = systemctl(&["disable", "--now", "guard-backup.timer"]);
        let _ = std::fs::remove_file(UNIT_TIMER);
        let _ = std::fs::remove_file(UNIT_SERVICE);
        let _ = systemctl(&["daemon-reload"]);
        Ok("The nightly backup is off. Backups you already have stay where they are.".into())
    }
}

/// `guard backup status | setup <repo> <source>... | run | test | auto | schedule on|off`. Needs root.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let v: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match v.as_slice() {
        ["status"] => {
            print!("{}", status_text());
            return Ok(0);
        }
        ["setup", repo, sources @ ..] => setup(
            repo,
            &sources.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        ),
        ["run"] => run(),
        ["test"] => test(),
        ["auto"] => auto(),
        ["schedule", "on"] => schedule(true),
        ["schedule", "off"] => schedule(false),
        _ => anyhow::bail!(
            "usage: guard backup status | setup <backup-folder> <folder-to-back-up>... | run | test | auto | schedule on|off"
        ),
    };
    match result {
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

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn choices_are_checked() {
        assert!(validate("/mnt/backup/guard", &s(&["/etc", "/var/www"])).is_ok());
        for bad in [
            ("backup", vec!["/etc"]),
            ("/", vec!["/etc"]),
            ("/mnt/b", vec![]),
            ("/mnt/b", vec!["/etc/../root"]),
            ("/mnt/b", vec!["/mnt/b/data"]),
            ("/var/backup", vec!["/var"]),
            ("/mnt/b", vec!["/proc"]),
            ("/mnt/b c", vec!["/etc"]),
            ("/mnt/b", vec!["etc"]),
        ] {
            assert!(validate(bad.0, &s(&bad.1)).is_err(), "{bad:?}");
        }
        assert!(
            validate(
                "/mnt/b",
                &s(&[
                    "/etc", "/etc", "/a", "/b", "/c", "/d", "/e", "/f", "/g", "/h", "/i"
                ])
            )
            .is_err()
        );
    }

    #[test]
    fn settings_round_trip() {
        let c = validate("/mnt/b", &s(&["/etc", "/home"])).unwrap();
        assert_eq!(parse(&render(&c)), Some(c));
        assert!(
            parse("repo=/mnt/b\nsource=/mnt/b/x\n").is_none(),
            "an overlapping file on disk is not trusted"
        );
    }

    #[test]
    fn only_small_plain_files_are_used_for_the_test() {
        let ls = "{\"struct_type\":\"snapshot\"}\n{\"type\":\"dir\",\"path\":\"/etc\",\"size\":0}\n{\"type\":\"file\",\"path\":\"/etc/hostname\",\"size\":10}\n{\"type\":\"file\",\"path\":\"/etc/big\",\"size\":99999999}\n{\"type\":\"file\",\"path\":\"/etc/we*ird\",\"size\":5}\n{\"type\":\"file\",\"path\":\"/etc/empty\",\"size\":0}\nnot json\n";
        assert_eq!(test_candidates(ls), vec!["/etc/hostname"]);
    }
}

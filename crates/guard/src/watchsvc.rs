//! Runs `guard watch` as a systemd service, so the watcher starts on boot and comes back after a crash.
//! Install and remove are explicit, reversible, and only touch one unit file.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// The unit file Guard writes.
pub const UNIT_FILE: &str = "/etc/systemd/system/guard-watch.service";
const UNIT_NAME: &str = "guard-watch";
const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// What the Settings page shows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// This server runs systemd.
    pub systemd: bool,
    /// Guard's unit file is there.
    pub installed: bool,
    /// The service is running now.
    pub active: bool,
}

/// The unit text for a binary at `exe`.
#[must_use]
pub fn unit_text(exe: &str) -> String {
    format!(
        "[Unit]\nDescription=OwnInternet Guard watcher\nAfter=network-online.target\nWants=network-online.target\n\n\
[Service]\nType=simple\nExecStart={exe} watch --interval 60\nRestart=on-failure\nRestartSec=15\n\
NoNewPrivileges=yes\nPrivateTmp=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\nLockPersonality=yes\nRestrictSUIDSGID=yes\n\n\
[Install]\nWantedBy=multi-user.target\n"
    )
}

/// Only a plain, absolute path may go into the unit file.
pub fn plain_path(exe: &str) -> Result<(), String> {
    if !exe.starts_with('/')
        || exe.is_empty()
        || !exe
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b))
        || exe.contains("..")
    {
        return Err("Guard is installed at a path with unusual characters, so it will not be put in a service file. Move it to /usr/local/bin/guard.".into());
    }
    Ok(())
}

/// The binary and its folder must belong to root and not be writable by others, since the
/// service runs it as root on every boot.
pub fn root_only(path: &Path) -> Result<(), String> {
    for p in [path, path.parent().unwrap_or(Path::new("/"))] {
        let md =
            std::fs::metadata(p).map_err(|e| format!("cannot look at {}: {e}", p.display()))?;
        if md.uid() != 0 || md.permissions().mode() & 0o022 != 0 {
            return Err(format!(
                "{} is not owned by root or can be changed by others, so it will not run as a service.",
                p.display()
            ));
        }
    }
    Ok(())
}

fn systemd_here() -> bool {
    Path::new("/run/systemd/system").exists()
}

fn systemctl(args: &[&str]) -> Result<std::process::Output, String> {
    let mut child = Command::new("systemctl")
        .args(args)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run systemctl: {e}"))?;
    let start = std::time::Instant::now();
    loop {
        if child.try_wait().map_err(|e| e.to_string())?.is_some() {
            return child.wait_with_output().map_err(|e| e.to_string());
        }
        if start.elapsed() > Duration::from_secs(60) {
            let _ = child.kill();
            return Err("systemctl took too long".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn run_ok(args: &[&str]) -> Result<(), String> {
    let o = systemctl(args)?;
    if o.status.success() {
        Ok(())
    } else {
        Err(format!(
            "systemctl {} failed: {}",
            args.join(" "),
            crate::sanitize::clean(String::from_utf8_lossy(&o.stderr).trim())
        ))
    }
}

/// Reads the state (changes nothing).
#[must_use]
pub fn status() -> Status {
    let systemd = systemd_here();
    let installed = Path::new(UNIT_FILE).exists();
    let active = systemd
        && installed
        && systemctl(&["is-active", "--quiet", UNIT_NAME]).is_ok_and(|o| o.status.success());
    Status {
        systemd,
        installed,
        active,
    }
}

/// Installs and starts the service.
pub fn install() -> Result<String, String> {
    if !systemd_here() {
        return Err("This server does not run systemd, so Guard cannot add a service. Run sudo guard watch yourself.".into());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe_s = exe.to_string_lossy().into_owned();
    plain_path(&exe_s)?;
    root_only(&exe)?;
    std::fs::write(UNIT_FILE, unit_text(&exe_s))
        .map_err(|e| format!("cannot write {UNIT_FILE}: {e}"))?;
    std::fs::set_permissions(UNIT_FILE, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| e.to_string())?;
    run_ok(&["daemon-reload"])?;
    run_ok(&["enable", "--now", UNIT_NAME])?;
    Ok("The watcher now starts on boot and restarts if it stops.".into())
}

/// Stops and removes the service.
pub fn remove() -> Result<String, String> {
    if systemd_here() && Path::new(UNIT_FILE).exists() {
        let _ = run_ok(&["disable", "--now", UNIT_NAME]);
    }
    let _ = std::fs::remove_file(UNIT_FILE);
    if systemd_here() {
        let _ = run_ok(&["daemon-reload"]);
    }
    Ok("The watcher service is removed. Start the watcher by hand with sudo guard watch if you still want it.".into())
}

/// `guard watch-service install|remove|status`. Needs root.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let done = |r: Result<String, String>| match r {
        Ok(m) => {
            println!("{m}");
            0
        }
        Err(e) => {
            println!("{e}");
            1
        }
    };
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["status"] => {
            println!("{}", serde_json::to_string(&status())?);
            Ok(0)
        }
        ["install"] => Ok(done(install())),
        ["remove"] => Ok(done(remove())),
        _ => anyhow::bail!("usage: guard watch-service install | remove | status"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_runs_the_watcher_with_limits() {
        let t = unit_text("/usr/local/bin/guard");
        assert!(t.contains("ExecStart=/usr/local/bin/guard watch --interval 60"));
        assert!(
            t.contains("Restart=on-failure")
                && t.contains("NoNewPrivileges=yes")
                && t.contains("WantedBy=multi-user.target")
        );
    }

    #[test]
    fn only_plain_paths_go_into_the_unit() {
        assert!(plain_path("/usr/local/bin/guard").is_ok());
        for bad in [
            "guard",
            "/tmp/a b/guard",
            "/tmp/x\nExecStartPre=/bin/evil",
            "/tmp/../etc/guard",
            "/tmp/$(x)",
            "",
        ] {
            assert!(plain_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_binary_others_can_change_is_refused() {
        let d = std::env::temp_dir().join(format!("guard-svc-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("guard");
        std::fs::write(&f, "x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(root_only(&f).is_err(), "world-writable file");
        assert!(root_only(Path::new("/definitely/not/here")).is_err());
        let _ = std::fs::remove_dir_all(d);
    }
}

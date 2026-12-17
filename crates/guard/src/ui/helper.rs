//! Root helper: the only part of the UI that can change the server. It accepts a
//! fixed list of operations over a local socket and re-runs this same binary.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::profile::PERSONAL_MODULES;

/// Largest answer the helper hands back.
const MAX_ANSWER: usize = 2 * 1024 * 1024;
const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// What the helper returned for one operation.
#[derive(Debug, Clone)]
pub struct Answer {
    pub exit: i32,
    pub body: String,
}

/// How the web process asks for work. Tests plug in a fake.
pub trait Backend: Send + Sync {
    fn call(&self, op: &str, args: &[&str]) -> Result<Answer, String>;
}

/// Web-side client for the helper socket.
pub struct SocketBackend {
    pub path: PathBuf,
    pub token: String,
}

impl Backend for SocketBackend {
    fn call(&self, op: &str, args: &[&str]) -> Result<Answer, String> {
        let mut stream = UnixStream::connect(&self.path).map_err(|e| format!("helper not reachable: {e}"))?;
        let mut line = format!("{}\t{op}", self.token);
        for a in args {
            line.push('\t');
            line.push_str(a);
        }
        line.push('\n');
        stream.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
        let mut reader = BufReader::new(stream);
        let mut first = String::new();
        reader.read_line(&mut first).map_err(|e| e.to_string())?;
        let mut body = String::new();
        reader
            .take(MAX_ANSWER as u64)
            .read_to_string(&mut body)
            .map_err(|e| e.to_string())?;
        let first = first.trim_end();
        if let Some(rest) = first.strip_prefix("OK ") {
            let exit = rest.parse().unwrap_or(-1);
            Ok(Answer { exit, body })
        } else {
            Err(first.strip_prefix("ERR ").unwrap_or(first).to_owned())
        }
    }
}

/// Plan hash used so apply only runs the plan the owner saw.
#[must_use]
pub fn plan_hash(text: &str) -> String {
    let mut h = DefaultHasher::new();
    text.hash(&mut h);
    format!("{:016x}", h.finish())
}

/// Deadman argument for a module: lockout modules get a timer.
#[must_use]
pub fn deadman_for(module: &str) -> &'static str {
    if module == "ssh.server" || module == "firewall.inbound" {
        "5m"
    } else {
        "off"
    }
}

fn run_guard(exe: &Path, args: &[&str]) -> Result<Answer, String> {
    let out = Command::new(exe)
        .args(args)
        .env("PATH", SAFE_PATH)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("could not run guard: {e}"))?;
    let mut body = String::from_utf8_lossy(&out.stdout).into_owned();
    let err = String::from_utf8_lossy(&out.stderr);
    if !err.trim().is_empty() && (body.trim().is_empty() || !out.status.success()) {
        body.push_str("\n");
        body.push_str(err.trim());
    }
    Ok(Answer {
        exit: out.status.code().unwrap_or(-1),
        body,
    })
}

fn known_module(m: &str) -> bool {
    PERSONAL_MODULES.contains(&m)
}

/// Runs one whitelisted operation. Anything else is refused.
pub fn execute(exe: &Path, op: &str, args: &[&str]) -> Result<Answer, String> {
    match (op, args) {
        ("check", []) => run_guard(exe, &["--json", "check"]),
        ("history", []) => run_guard(exe, &["history"]),
        ("undo", []) => run_guard(exe, &["undo", "--last"]),
        ("plan", [m]) if known_module(m) => run_guard(exe, &["plan", "--module", m]),
        ("apply", [m, hash]) if known_module(m) => {
            let plan = run_guard(exe, &["plan", "--module", m])?;
            if plan_hash(&plan.body) != *hash {
                return Err("The plan changed since you looked at it. Open the fix again.".into());
            }
            run_guard(
                exe,
                &["apply", "--module", m, "--deadman", deadman_for(m), "--yes"],
            )
        }
        _ => Err("refused: unknown operation".into()),
    }
}

/// Starts serving on `path`; the socket belongs to `owner_uid` and nobody else.
pub fn serve(exe: PathBuf, path: &Path, token: String, owner_uid: u32) -> std::io::Result<()> {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    std::os::unix::fs::chown(path, Some(owner_uid), None)?;
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let mut line = String::new();
        if BufReader::new(&stream).take(2048).read_line(&mut line).is_err() {
            continue;
        }
        let parts: Vec<&str> = line.trim_end_matches('\n').split('\t').collect();
        let reply = match parts.as_slice() {
            [t, op, rest @ ..] if constant_eq(t, &token) => execute(&exe, op, rest),
            _ => Err("refused: bad token".into()),
        };
        match reply {
            Ok(a) => {
                let _ = writeln!(stream, "OK {}", a.exit);
                let _ = stream.write_all(a.body.as_bytes());
            }
            Err(e) => {
                let _ = writeln!(stream, "ERR {}", e.replace('\n', " "));
            }
        }
    }
    Ok(())
}

fn constant_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0_u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_refuses_unknown_ids() {
        let exe = Path::new("/bin/true");
        assert!(execute(exe, "plan", &["rm -rf /"]).is_err());
        assert!(execute(exe, "apply", &["ssh.server;id", "x"]).is_err());
        assert!(execute(exe, "shell", &["ls"]).is_err());
        assert!(execute(exe, "confirm", &[]).is_err());
        assert!(execute(exe, "check", &["--evil"]).is_err());
    }

    #[test]
    fn apply_refuses_changed_plan() {
        let exe = Path::new("/bin/true");
        let err = execute(exe, "apply", &["kernel.sysctl", "0000"]).unwrap_err();
        assert!(err.contains("plan changed"));
    }

    #[test]
    fn lockout_modules_get_a_timer() {
        assert_eq!(deadman_for("ssh.server"), "5m");
        assert_eq!(deadman_for("firewall.inbound"), "5m");
        assert_eq!(deadman_for("kernel.sysctl"), "off");
    }
}

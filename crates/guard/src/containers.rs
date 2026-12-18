//! Container watch: running Docker containers that have more power over the server than they need.
//!
//! A container that is privileged, shares the host's network or process list, or has the Docker socket
//! mounted can take over the whole server if the program inside it is hacked. Read-only: Guard only asks
//! Docker to describe the running containers.

use std::time::Duration;

use serde_json::Value;
use vps_ready::sys::{Cmd, Runner};

use crate::finding::{Actor, GuardFinding, SeverityJson, Status};
use crate::label::Label;
use crate::sanitize;
use crate::untrusted::UntrustedText;

/// What is risky about each container in `docker inspect` JSON: `(name, reasons)`.
#[must_use]
pub fn risky(inspect: &Value) -> Vec<(String, Vec<&'static str>)> {
    let mut out = Vec::new();
    for c in inspect.as_array().map(Vec::as_slice).unwrap_or_default() {
        let name = c.get("Name").and_then(Value::as_str).unwrap_or("?").trim_start_matches('/').to_owned();
        let host = c.get("HostConfig").unwrap_or(&Value::Null);
        let mut why = Vec::new();
        if host.get("Privileged").and_then(Value::as_bool) == Some(true) {
            why.push("runs privileged (full power over the server)");
        }
        if host.get("NetworkMode").and_then(Value::as_str) == Some("host") {
            why.push("shares the server's network");
        }
        if host.get("PidMode").and_then(Value::as_str) == Some("host") {
            why.push("can see every program on the server");
        }
        if host.get("CapAdd").and_then(Value::as_array).is_some_and(|a| a.iter().filter_map(Value::as_str).any(|c| matches!(c, "ALL" | "SYS_ADMIN" | "SYS_MODULE" | "SYS_PTRACE"))) {
            why.push("has dangerous extra powers (capabilities)");
        }
        let mounts = c.get("Mounts").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
        if mounts.iter().any(|m| m.get("Source").and_then(Value::as_str).is_some_and(|s| s.ends_with("/docker.sock"))) {
            why.push("has the Docker socket mounted (can start any container)");
        }
        if mounts.iter().any(|m| m.get("Source").and_then(Value::as_str) == Some("/") && m.get("RW").and_then(Value::as_bool) != Some(false)) {
            why.push("has the whole server disk mounted writable");
        }
        if !why.is_empty() {
            out.push((name, why));
        }
    }
    out
}

/// `CONT-001`.
#[must_use]
pub fn check(runner: &dyn Runner) -> GuardFinding {
    let id = "CONT-001";
    let title = "Containers do not have more power than they need".to_owned();
    let mk = |status, sev, explanation: String, detail: Option<UntrustedText>| GuardFinding {
        id: id.into(),
        status,
        severity: sev,
        label: Label::Optional,
        title: title.clone(),
        explanation,
        fix_id: None,
        next_step: Actor::Owner,
        detail,
    };
    let run = |args: &[&str]| runner.run(&Cmd::new("docker").args(args.iter().copied()).timeout(Duration::from_secs(20)));
    let Ok(ps) = run(&["ps", "-q", "--no-trunc"]) else {
        return mk(Status::Skip, SeverityJson::Medium, "Docker is not installed or not running here, so there are no containers to look at.".into(), None);
    };
    if !ps.ok() {
        return mk(Status::Skip, SeverityJson::Medium, "Docker did not answer, so containers were not looked at.".into(), None);
    }
    let ids: Vec<String> = String::from_utf8_lossy(&ps.stdout).split_whitespace().filter(|s| s.len() >= 12 && s.chars().all(|c| c.is_ascii_hexdigit())).take(100).map(str::to_owned).collect();
    if ids.is_empty() {
        return mk(Status::Pass, SeverityJson::Medium, "No containers are running.".into(), None);
    }
    let mut args = vec!["inspect".to_owned()];
    args.extend(ids.iter().cloned());
    let Ok(out) = runner.run(&Cmd::new("docker").args(args).timeout(Duration::from_secs(30))) else {
        return mk(Status::Unknown, SeverityJson::Medium, "Docker would not describe the containers.".into(), None);
    };
    let Ok(json) = serde_json::from_slice::<Value>(&out.stdout) else {
        return mk(Status::Unknown, SeverityJson::Medium, "Docker's answer could not be read.".into(), None);
    };
    let bad = risky(&json);
    if bad.is_empty() {
        return mk(Status::Pass, SeverityJson::Medium, format!("{} running containers; none is privileged, shares the server's network, or has the Docker socket mounted.", ids.len()), None);
    }
    let lines: Vec<String> = bad.iter().map(|(n, w)| format!("{}: {}", sanitize::clean(n), w.join(", "))).collect();
    mk(
        Status::Fail,
        SeverityJson::High,
        format!("If a program inside one of these is hacked, the attacker can reach the whole server:\n{}\nRemove the extra power unless the container really needs it.", sanitize::format_item_list(&lines)),
        Some(UntrustedText::from_raw(&lines.join("\n"))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use vps_ready::sys::fake::FakeRunner;
    use vps_ready::sys::Output;

    #[test]
    fn risky_settings_are_named() {
        let j = json!([
            {"Name": "/web", "HostConfig": {"Privileged": false, "NetworkMode": "bridge"}, "Mounts": []},
            {"Name": "/agent", "HostConfig": {"Privileged": true, "NetworkMode": "host", "CapAdd": ["SYS_ADMIN"]},
             "Mounts": [{"Source": "/var/run/docker.sock", "RW": true}]},
            {"Name": "/backup", "HostConfig": {}, "Mounts": [{"Source": "/", "RW": false}]}
        ]);
        let r = risky(&j);
        assert_eq!(r.len(), 1, "read-only root mount and plain containers are fine");
        assert_eq!(r[0].0, "agent");
        assert_eq!(r[0].1.len(), 4);
    }

    #[test]
    fn no_docker_is_skipped_and_a_clean_host_passes() {
        assert_eq!(check(&FakeRunner::new()).status, Status::Skip);
        let ok = |s: &str| Output { status: 0, stdout: s.as_bytes().to_vec(), stderr: vec![] };
        let id = "a".repeat(64);
        let r = FakeRunner::new().on("docker", ["ps"], ok(&id)).on("docker", ["inspect"], ok(r#"[{"Name":"/web","HostConfig":{},"Mounts":[]}]"#));
        assert_eq!(check(&r).status, Status::Pass);
        let none = FakeRunner::new().on("docker", ["ps"], ok(""));
        assert_eq!(check(&none).status, Status::Pass);
    }
}

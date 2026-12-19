//! `guard webfw`: the web firewall (ModSecurity with the OWASP rules, an add-on) that Guard installs for Apache.
//!
//! It starts in detect-only mode: attacks are logged and nothing is blocked. This switches between detect-only
//! and blocking, and reads what the log has recorded. Every change is tested with Apache's own configuration
//! test before Apache reloads, and the old file is put back if the test fails.

use std::collections::BTreeMap;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::sanitize;

/// The engine setting file.
pub const CONF: &str = "/etc/modsecurity/modsecurity.conf";
/// Where ModSecurity writes what it noticed.
pub const AUDIT: &str = "/var/log/apache2/modsec_audit.log";
const TAIL: u64 = 4 << 20;

/// Whether `text` sets the engine to `On`, `DetectionOnly` or `Off` (the last setting wins), as Apache would read it.
#[must_use]
pub fn engine(text: &str) -> Option<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("SecRuleEngine "))
        .map(|v| v.trim().to_owned())
        .next_back()
}

/// The same text with the engine line set to `mode` (added when missing).
#[must_use]
pub fn with_engine(text: &str, mode: &str) -> String {
    let mut out = String::new();
    let mut done = false;
    for l in text.lines() {
        if l.trim_start().starts_with("SecRuleEngine ") {
            out.push_str(&format!("SecRuleEngine {mode}\n"));
            done = true;
        } else {
            out.push_str(l);
            out.push('\n');
        }
    }
    if !done {
        out.push_str(&format!("SecRuleEngine {mode}\n"));
    }
    out
}

/// Rule messages and how often each appeared in audit-log text: `[msg "..."]`.
#[must_use]
pub fn messages(log: &str) -> Vec<(String, u32)> {
    let mut m: BTreeMap<String, u32> = BTreeMap::new();
    for l in log
        .lines()
        .filter(|l| l.starts_with("Message:") || l.starts_with("ModSecurity:"))
    {
        if let Some(rest) = l.split("[msg \"").nth(1) {
            if let Some(msg) = rest.split('"').next() {
                *m.entry(sanitize::clean(msg).chars().take(120).collect())
                    .or_default() += 1;
            }
        }
    }
    let mut v: Vec<(String, u32)> = m.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v
}

/// How many logged requests the anomaly score says would be (or were) refused.
#[must_use]
pub fn would_block(msgs: &[(String, u32)]) -> u32 {
    msgs.iter()
        .filter(|(m, _)| m.contains("Anomaly Score Exceeded"))
        .map(|(_, n)| n)
        .sum()
}

fn tail_of(path: &str) -> String {
    let Ok(mut f) = std::fs::File::open(path) else {
        return String::new();
    };
    let len = f.metadata().map_or(0, |m| m.len());
    let _ = f.seek(SeekFrom::Start(len.saturating_sub(TAIL)));
    let mut buf = Vec::new();
    let _ = f.take(TAIL).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn tool(name: &str) -> Option<String> {
    ["/usr/sbin", "/usr/bin", "/sbin", "/bin"]
        .iter()
        .map(|d| format!("{d}/{name}"))
        .find(|p| Path::new(p).exists())
}

fn quiet(name: &str, args: &[&str]) -> Result<(), String> {
    let p = tool(name).ok_or_else(|| format!("{name} is not installed"))?;
    let o = Command::new(p)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| e.to_string())?;
    if o.status.success() {
        Ok(())
    } else {
        Err(sanitize::clean(
            String::from_utf8_lossy(&o.stderr)
                .lines()
                .last()
                .unwrap_or("failed"),
        ))
    }
}

/// Whether the add-on is installed.
#[must_use]
pub fn installed() -> bool {
    Path::new("/usr/lib/apache2/modules/mod_security2.so").exists() && Path::new(CONF).exists()
}

/// Switches the engine. Tests Apache's configuration first and restores the old file on failure.
pub fn set_mode(mode: &str) -> Result<String, String> {
    anyhow_free(mode)?;
    if !installed() {
        return Err("The web firewall is not installed. Add it from Add-ons first.".into());
    }
    let old = std::fs::read_to_string(CONF).map_err(|e| e.to_string())?;
    if engine(&old).as_deref() == Some(mode) {
        return Ok(format!("It is already in {} mode.", label(mode)));
    }
    std::fs::write(CONF, with_engine(&old, mode)).map_err(|e| e.to_string())?;
    if let Err(e) = quiet("apache2ctl", &["configtest"]) {
        let _ = std::fs::write(CONF, &old);
        return Err(format!(
            "Apache refused the new setting, so the old one was put back: {e}"
        ));
    }
    if let Err(e) = quiet("systemctl", &["reload", "apache2"]) {
        let _ = std::fs::write(CONF, &old);
        let _ = quiet("systemctl", &["reload", "apache2"]);
        return Err(format!(
            "Apache could not reload, so the old setting was put back: {e}"
        ));
    }
    Ok(format!("The web firewall is now in {} mode.", label(mode)))
}

fn anyhow_free(mode: &str) -> Result<(), String> {
    if matches!(mode, "On" | "DetectionOnly") {
        Ok(())
    } else {
        Err("Unknown mode.".into())
    }
}

fn label(mode: &str) -> &'static str {
    if mode == "On" {
        "blocking"
    } else {
        "detect-only"
    }
}

/// Status text: first line `off`, `detect`, `block` or `unknown`.
#[must_use]
pub fn status_text() -> String {
    if !installed() {
        return "off\n".into();
    }
    let mode = match engine(&std::fs::read_to_string(CONF).unwrap_or_default()).as_deref() {
        Some("On") => "block",
        Some("DetectionOnly") => "detect",
        Some("Off") => "off",
        _ => "unknown",
    };
    let m = messages(&tail_of(AUDIT));
    let rules = Path::new("/usr/share/modsecurity-crs").exists()
        || Path::new("/etc/modsecurity/crs").exists();
    format!(
        "{mode}\nrules {}\nwould_block {}\n",
        if rules { "yes" } else { "no" },
        would_block(&m)
    )
}

/// The most common recent rule messages, one per line: `count message`.
#[must_use]
pub fn recent_text() -> String {
    let m = messages(&tail_of(AUDIT));
    if m.is_empty() {
        return "Nothing logged yet.\n".into();
    }
    m.iter()
        .take(10)
        .map(|(t, n)| format!("{n} {t}\n"))
        .collect()
}

/// `sudo guard webfw status | block | detect | recent`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let r: Result<String, String> = match a.as_slice() {
        ["status"] => Ok(status_text()),
        ["block"] => set_mode("On"),
        ["detect"] => set_mode("DetectionOnly"),
        ["recent"] => Ok(recent_text()),
        _ => anyhow::bail!("usage: guard webfw status | block | detect | recent"),
    };
    match r {
        Ok(t) => {
            print!(
                "{}",
                if t.ends_with('\n') {
                    t
                } else {
                    format!("{t}\n")
                }
            );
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
    fn the_engine_line_is_read_and_rewritten() {
        let t = "SecRuleEngine DetectionOnly\nSecAuditEngine RelevantOnly\n";
        assert_eq!(engine(t).as_deref(), Some("DetectionOnly"));
        assert_eq!(engine("# SecRuleEngine On\n"), None);
        assert_eq!(
            with_engine(t, "On"),
            "SecRuleEngine On\nSecAuditEngine RelevantOnly\n"
        );
        assert_eq!(with_engine("A\n", "On"), "A\nSecRuleEngine On\n");
        assert_eq!(
            with_engine("SecRuleEngine Off\nSecRuleEngine Off\n", "DetectionOnly")
                .matches("DetectionOnly")
                .count(),
            2
        );
    }

    #[test]
    fn log_messages_are_counted_and_cleaned() {
        let log = "Message: Warning. Matched [id \"942100\"] [msg \"SQL Injection Attack Detected via libinjection\"]\nMessage: x [msg \"SQL Injection Attack Detected via libinjection\"]\nMessage: y [msg \"Inbound Anomaly Score Exceeded (Total Score: 10)\"]\nGET /evil [msg \"not a message line\"]\nMessage: z [msg \"bad\u{1b}[31m\"]\n";
        let m = messages(log);
        assert_eq!(
            m[0],
            (
                "SQL Injection Attack Detected via libinjection".to_owned(),
                2
            )
        );
        assert_eq!(would_block(&m), 1);
        assert!(m.iter().all(|(t, _)| !t.contains('\u{1b}')) && m.len() == 3);
    }

    #[test]
    fn only_known_modes_are_accepted() {
        assert!(
            anyhow_free("On").is_ok()
                && anyhow_free("DetectionOnly").is_ok()
                && anyhow_free("Off").is_err()
                && anyhow_free("On\nInclude /x").is_err()
        );
    }
}

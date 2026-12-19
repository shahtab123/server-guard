//! Small health readings for the Overview tiles. Read-only, from /proc and `df`.

use std::process::Command;

/// What the Overview shows about the machine.
#[derive(Debug, Clone, Default)]
pub struct Sys {
    pub host: String,
    pub os: String,
    pub cpu_pct: Option<u32>,
    pub mem_pct: Option<u32>,
    pub disk_pct: Option<u32>,
    pub uptime: Option<String>,
}

/// `Key:   123 kB` from /proc/meminfo style text.
#[must_use]
pub fn meminfo_value(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let rest = l.strip_prefix(key)?.strip_prefix(':')?;
        rest.split_whitespace().next()?.parse().ok()
    })
}

/// Percent of memory in use from /proc/meminfo text.
#[must_use]
pub fn mem_percent(text: &str) -> Option<u32> {
    let total = meminfo_value(text, "MemTotal")?;
    let avail = meminfo_value(text, "MemAvailable")?;
    if total == 0 {
        return None;
    }
    Some((total.saturating_sub(avail) * 100 / total) as u32)
}

/// Load average (1 minute) as a percent of the CPU count, capped at 100.
#[must_use]
pub fn cpu_percent(loadavg: &str, cores: usize) -> Option<u32> {
    let load: f64 = loadavg.split_whitespace().next()?.parse().ok()?;
    let pct = (load / cores.max(1) as f64 * 100.0).round();
    Some(pct.clamp(0.0, 100.0) as u32)
}

/// `Use%` of `/` from `df -P /` output.
#[must_use]
pub fn disk_percent(df: &str) -> Option<u32> {
    let line = df.lines().nth(1)?;
    line.split_whitespace()
        .nth(4)?
        .trim_end_matches('%')
        .parse()
        .ok()
}

/// "3d 4h", "5h 12m" or "7m".
#[must_use]
pub fn uptime_text(secs: u64) -> String {
    let (d, h, m) = (secs / 86400, secs % 86400 / 3600, secs % 3600 / 60);
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

fn os_name() -> String {
    std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("PRETTY_NAME="))
                .map(|v| v.trim_matches('"').to_owned())
        })
        .unwrap_or_else(|| "Linux".into())
}

/// Reads the current values. Anything unreadable is left out, never guessed.
#[must_use]
pub fn read() -> Sys {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let df = Command::new("df")
        .args(["-P", "/"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    Sys {
        host: std::fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|s| s.trim().to_owned())
            .unwrap_or_else(|_| "this server".into()),
        os: os_name(),
        cpu_pct: std::fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|t| cpu_percent(&t, cores)),
        mem_pct: std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|t| mem_percent(&t)),
        disk_pct: df.as_deref().and_then(disk_percent),
        uptime: std::fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|t| t.split_whitespace().next()?.split('.').next()?.parse().ok())
            .map(uptime_text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_readings() {
        let mem = "MemTotal:  1000 kB\nMemFree: 10 kB\nMemAvailable:  400 kB\n";
        assert_eq!(mem_percent(mem), Some(60));
        assert_eq!(cpu_percent("0.50 0.2 0.1 1/100 5", 2), Some(25));
        assert_eq!(cpu_percent("9.0 1 1 1/1 1", 2), Some(100));
        let df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 100 44 56 44% /\n";
        assert_eq!(disk_percent(df), Some(44));
        assert_eq!(uptime_text(90_000), "1d 1h");
        assert_eq!(uptime_text(420), "7m");
    }
}

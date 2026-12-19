//! Rescue sheet printed before SSH/firewall changes that can lock the owner out.

use std::io::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

/// What to print / put in JSON before a risky apply.
#[derive(Debug, Clone, Serialize)]
pub struct RescueSheet {
    pub title: String,
    pub provider_console: String,
    pub undo_command: String,
    pub confirm_command: String,
    pub deadline_unix: u64,
    pub deadline_human: String,
    pub window: String,
    pub next_step: String,
}

impl RescueSheet {
    pub fn for_window(window: Duration) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let deadline = now + window;
        let secs = deadline.as_secs();
        let human = format_unix(secs);
        let mins = window.as_secs() / 60;
        let rem = window.as_secs() % 60;
        let window_s = if rem == 0 {
            format!("{mins}m")
        } else {
            format!("{mins}m{rem}s")
        };
        Self {
            title: "Rescue sheet — read before changes that can lock you out".into(),
            provider_console:
                "If SSH fails: open your hosting provider's web console (serial/VNC), \
                 log in as root or the deploy user, then run the undo command below."
                    .into(),
            undo_command: "sudo guard undo --last".into(),
            confirm_command: "sudo guard confirm   # from a NEW SSH login only".into(),
            deadline_unix: secs,
            deadline_human: human,
            window: window_s,
            next_step: "owner".into(),
        }
    }

    pub fn write_text(&self, out: &mut dyn Write) -> std::io::Result<()> {
        writeln!(out, "======== {} ========", self.title)?;
        writeln!(out, "{}", self.provider_console)?;
        writeln!(out)?;
        writeln!(out, "Undo (any session, including the console):")?;
        writeln!(out, "  {}", self.undo_command)?;
        writeln!(out, "Keep the change (new SSH login only):")?;
        writeln!(out, "  {}", self.confirm_command)?;
        writeln!(
            out,
            "Deadline: {} (unix {}) — window {}",
            self.deadline_human, self.deadline_unix, self.window
        )?;
        writeln!(out, "next_step: {}", self.next_step)?;
        writeln!(out, "==========================================")?;
        Ok(())
    }
}

pub(crate) fn format_unix(secs: u64) -> String {
    // UTC rough formatting without chrono dependency.
    let days = secs / 86400;
    let rem = secs % 86400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    // 1970-01-01 + days — good enough for a deadline line.
    let (y, mo, d) = civil_from_days(days as i64);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02} UTC")
}

fn civil_from_days(z: i64) -> (i32, u32, u32) {
    // Howard Hinnant algorithms.
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}

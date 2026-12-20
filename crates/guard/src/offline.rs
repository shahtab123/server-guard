//! Offline mode: Guard makes no network connection of its own while it is on.
//!
//! On: no alert delivery (ntfy, Telegram, webhook), no version notice, no Code watch lookups at OSV, no add-on
//! downloads. Checks, fixes, the web page, decoys and the watcher still work, and alerts are still written to the
//! local log. Meant for private and locked-down servers. Turn it on with `sudo guard offline on`, or set the
//! environment variable `GUARD_OFFLINE=1` for one run.

use std::path::Path;

/// Present while offline mode is on.
pub const MARKER: &str = "/var/lib/guard/offline";

/// True when Guard must not open a network connection.
#[must_use]
pub fn is_on() -> bool {
    std::env::var_os("GUARD_OFFLINE").is_some_and(|v| v == "1") || Path::new(MARKER).exists()
}

/// The refusal to show when a feature needs the network, or `None` when it may go ahead.
#[must_use]
pub fn refusal(what: &str) -> Option<String> {
    is_on().then(|| {
        format!(
            "Offline mode is on, so Guard will not {what}. Turn it off with: sudo guard offline off"
        )
    })
}

/// `guard offline on | off | status`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["status"] | [] => println!("Offline mode is {}.", if is_on() { "on" } else { "off" }),
        ["on"] => {
            anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
            if let Some(dir) = std::path::Path::new(MARKER).parent() {
                std::fs::create_dir_all(dir)?;
            }
            std::fs::write(MARKER, "on\n")?;
            println!(
                "Offline mode is on. Guard makes no network connection of its own: no alert delivery, version notice, Code watch lookup or add-on download."
            );
        }
        ["off"] => {
            anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
            let _ = std::fs::remove_file(MARKER);
            println!("Offline mode is off.");
        }
        _ => anyhow::bail!("usage: guard offline on | off | status"),
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refusal_names_the_way_back() {
        // Cannot flip the global switch in a unit test; check the wording on the real value.
        let r = refusal("send alerts");
        if is_on() {
            assert!(r.is_some_and(|m| m.contains("guard offline off")));
        } else {
            assert!(r.is_none());
        }
    }
}

//! Forward dead-man timer / boot-hook argv to [`vps_ready::cli`].
//!
//! The timer and boot hook run this binary as:
//! - `rollback --txn <ID> --deadman`
//! - `rollback --deadman-boot`
//! - `version`
//!
//! Those must hit the same engine as `vps-ready`, with `current_exe()` as the
//! binary the next arm copies (so the hook keeps calling `guard`).

use std::ffi::OsString;
use std::process::ExitCode;

use clap::Parser;

/// Whether `args` (including argv0) is a dead-man / version call the engine
/// expects on this binary path.
#[must_use]
pub fn is_engine_forward(args: &[OsString]) -> bool {
    let Some(cmd) = args.get(1).and_then(|s| s.to_str()) else {
        return false;
    };
    match cmd {
        "version" => true,
        "rollback" => true,
        // Upstream also accepts the long forms the units emit.
        _ => false,
    }
}

/// Parse argv as `vps-ready` and run it. Caller must have checked
/// [`is_engine_forward`].
pub fn run_forwarded(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    // Clap's command name is whatever argv0 is; the subcommands match.
    let cli = vps_ready::cli::Cli::parse_from(args);
    match vps_ready::cli::run(&cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("guard: {err:#}");
            ExitCode::from(vps_ready::cli::EXIT_ERROR)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwards_rollback_deadman_and_version() {
        assert!(is_engine_forward(&[
            "guard".into(),
            "rollback".into(),
            "--txn".into(),
            "20260101T000000Z".into(),
            "--deadman".into(),
        ]));
        assert!(is_engine_forward(&[
            "guard".into(),
            "rollback".into(),
            "--deadman-boot".into(),
        ]));
        assert!(is_engine_forward(&["guard".into(), "version".into()]));
        assert!(!is_engine_forward(&["guard".into(), "check".into()]));
        assert!(!is_engine_forward(&["guard".into(), "apply".into()]));
        assert!(!is_engine_forward(&["guard".into()]));
    }

    #[test]
    fn version_through_forward_exits_zero() {
        let code = run_forwarded(["guard".into(), "version".into(), "--json".into()]);
        assert_eq!(code, ExitCode::SUCCESS);
    }
}

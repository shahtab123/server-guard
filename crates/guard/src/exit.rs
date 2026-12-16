//! Documented exit codes for every `guard` command.

/// Success: no failed or unknown findings (skipped are fine).
pub const EXIT_OK: u8 = 0;

/// The check finished and there is at least one failed or unknown finding.
pub const EXIT_FINDINGS: u8 = 1;

/// Usage error, unsupported system, or the command could not run.
pub const EXIT_ERROR: u8 = 2;

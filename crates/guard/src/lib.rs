//! OwnInternet Guard library: check, report, doctor, and safe fixes (milestone 2).
//!
//! `check` never changes the host. `plan` / `apply` / `confirm` / `undo` drive
//! the vps-ready engine as a library (no second apply engine).

#![forbid(unsafe_code)]
// The engine crates document every public item; this crate documents its modules and commands, not every field.
#![allow(missing_docs)]

pub mod addons;
pub mod agent;
pub mod alerts;
pub mod anomaly;
pub mod apply_cmd;
pub mod areas;
pub mod auditlog;
pub mod backup;
pub mod basics;
pub mod breakin;
pub mod chain;
pub mod changes;
pub mod check;
pub mod codewatch;
pub mod compliance;
pub mod containers;
pub mod containerscan;
pub mod containerwatch;
pub mod cves;
pub mod cveupdate;
pub mod decoys;
pub mod digest;
pub mod doctor;
pub mod domaincheck;
pub mod drill;
pub mod exit;
pub mod exposure;
pub mod fim;
pub mod finding;
pub mod fixpack;
pub mod fleet;
pub mod forward;
pub mod https;
pub mod hygiene;
pub mod incident;
pub mod kev;
pub mod keys;
pub mod label;
pub mod leakscan;
pub mod mcp;
pub mod offline;
pub mod outbound;
pub mod outside;
pub mod panic;
pub mod permfix;
pub mod private;
pub mod profile;
pub mod rebuild;
pub mod regress;
pub mod report;
pub mod rescue;
pub mod root;
pub mod sanitize;
pub mod score;
pub mod secretfix;
pub mod secrets;
pub mod selfupdate;
pub mod sitecheck;
pub mod speed;
pub mod tarpit;
pub mod trapblock;
pub mod ui;
pub mod untrusted;
pub mod updatecheck;
pub mod updates;
pub mod watch;
pub mod watchsvc;
pub mod webfw;
pub mod webroot;
pub mod webshell;

pub use breakin::{BreakinList, BreakinReview, ListStatus};
pub use check::{CheckOptions, CheckReport, run_check};
pub use doctor::{DoctorLevel, DoctorReport, is_supported_release, run_doctor};
pub use exit::{EXIT_ERROR, EXIT_FINDINGS, EXIT_OK};
pub use finding::{Actor, GuardFinding, Status};
pub use label::Label;
pub use report::{ReportFormat, render_report};
pub use score::{Score, score_of};

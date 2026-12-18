//! OwnInternet Guard library: check, report, doctor, and safe fixes (milestone 2).
//!
//! `check` never changes the host. `plan` / `apply` / `confirm` / `undo` drive
//! the vps-ready engine as a library (no second apply engine).

#![forbid(unsafe_code)]

pub mod agent;
pub mod apply_cmd;
pub mod breakin;
pub mod check;
pub mod doctor;
pub mod exit;
pub mod exposure;
pub mod finding;
pub mod forward;
pub mod kev;
pub mod label;
pub mod profile;
pub mod report;
pub mod rescue;
pub mod sanitize;
pub mod score;
pub mod secrets;
pub mod addons;
pub mod alerts;
pub mod root;
pub mod ui;
pub mod decoys;
pub mod watchsvc;
pub mod speed;
pub mod updates;
pub mod mcp;
pub mod outside;
pub mod hygiene;
pub mod containers;
pub mod webroot;
pub mod chain;
pub mod https;
pub mod outbound;
pub mod containerwatch;
pub mod fixpack;
pub mod offline;
pub mod tarpit;
pub mod trapblock;
pub mod fleet;
pub mod webfw;
pub mod updatecheck;
pub mod codewatch;
pub mod areas;
pub mod basics;
pub mod regress;
pub mod backup;
pub mod permfix;
pub mod auditlog;
pub mod rebuild;
pub mod changes;
pub mod keys;
pub mod panic;
pub mod secretfix;
pub mod drill;
pub mod watch;
pub mod webshell;
pub mod untrusted;

pub use breakin::{BreakinList, BreakinReview, ListStatus};
pub use check::{CheckOptions, CheckReport, run_check};
pub use doctor::{DoctorLevel, DoctorReport, is_supported_release, run_doctor};
pub use exit::{EXIT_ERROR, EXIT_FINDINGS, EXIT_OK};
pub use finding::{Actor, GuardFinding, Status};
pub use label::Label;
pub use report::{ReportFormat, render_report};
pub use score::{Score, score_of};

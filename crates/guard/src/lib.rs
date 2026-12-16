//! OwnInternet Guard library: check, report and doctor for milestone 1.
//!
//! `check` never changes the host. Findings wrap the vps-ready audit catalog
//! plus Guard-only exposure, secrets, KEV and break-in review checks.

#![forbid(unsafe_code)]

pub mod breakin;
pub mod check;
pub mod doctor;
pub mod exit;
pub mod exposure;
pub mod finding;
pub mod kev;
pub mod label;
pub mod report;
pub mod sanitize;
pub mod score;
pub mod secrets;
pub mod untrusted;

pub use breakin::{BreakinList, BreakinReview, ListStatus};
pub use check::{CheckOptions, CheckReport, run_check};
pub use doctor::{DoctorLevel, DoctorReport, is_supported_release, run_doctor};
pub use exit::{EXIT_ERROR, EXIT_FINDINGS, EXIT_OK};
pub use finding::{Actor, GuardFinding, Status};
pub use label::Label;
pub use report::{ReportFormat, render_report};
pub use score::{Score, score_of};

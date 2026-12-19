//! Guard findings: stable IDs, labels, next step, and plain-words text.

use serde::{Deserialize, Serialize};
use vps_ready::audit::{Finding, Outcome, Severity};

use crate::label::Label;
use crate::untrusted::UntrustedText;

/// Who should act on a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Actor {
    /// An assistant may gather more facts or propose a plan.
    Assistant,
    /// Only the owner should judge or approve.
    Owner,
}

impl Actor {
    /// Snake-case name for text and JSON consumers.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Assistant => "assistant",
            Self::Owner => "owner",
        }
    }
}

/// Pass / fail / unknown / skip for a Guard finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The host meets the check.
    Pass,
    /// The host does not meet the check.
    Fail,
    /// The check could not be completed.
    Unknown,
    /// The check does not apply.
    Skip,
}

impl Status {
    /// Lowercase status word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
            Self::Skip => "skip",
        }
    }
}

/// One finding in a Guard check report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardFinding {
    /// Stable ID, never reused for another check.
    pub id: String,
    /// Pass, fail, unknown or skip.
    pub status: Status,
    /// How much a failure matters.
    pub severity: SeverityJson,
    /// Must, Optional or Advanced.
    pub label: Label,
    /// Short title in plain words.
    pub title: String,
    /// Plain-words explanation of the risk and what was found.
    pub explanation: String,
    /// Module or Guard fix ID when there is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix_id: Option<String>,
    /// Who acts next.
    pub next_step: Actor,
    /// Optional detail taken from the host; always marked untrusted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<UntrustedText>,
}

/// Severity as lowercase JSON, matching vps-ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SeverityJson {
    /// Rarely exploitable alone.
    Low,
    /// Raises compromise risk.
    Medium,
    /// Directly exploitable.
    High,
}

impl From<Severity> for SeverityJson {
    fn from(value: Severity) -> Self {
        match value {
            Severity::Low => Self::Low,
            Severity::Medium => Self::Medium,
            Severity::High => Self::High,
        }
    }
}

impl SeverityJson {
    /// Lowercase severity word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// Score weight: high 10, medium 5, low 2.
    #[must_use]
    pub const fn weight(self) -> u32 {
        match self {
            Self::High => 10,
            Self::Medium => 5,
            Self::Low => 2,
        }
    }
}

impl GuardFinding {
    /// Builds a Guard finding from a vps-ready audit finding.
    #[must_use]
    pub fn from_audit(finding: &Finding) -> Self {
        let (status, detail_raw) = match &finding.outcome {
            Outcome::Pass => (Status::Pass, None),
            Outcome::Fail { found } => (Status::Fail, Some(found.as_str())),
            Outcome::Unknown { reason } => (Status::Unknown, Some(reason.as_str())),
            Outcome::Skip { reason } => (Status::Skip, Some(reason.as_str())),
        };
        // Guard/upstream sentences stay whole; only host-derived snippets are cleaned.
        let mut explanation = finding.control.why.clone();
        if let Some(detail) = finding.detail() {
            let listed = crate::sanitize::format_item_list(&[detail]);
            explanation = format!("{explanation}\nSeen:\n{listed}");
        }
        if let Some(note) = &finding.note {
            let listed = crate::sanitize::format_item_list(std::slice::from_ref(note));
            explanation = format!("{explanation}\nNote:\n{listed}");
        }
        if let Some(manual) = &finding.manual_fix {
            explanation = format!("{explanation}\nManual fix: {manual}");
        }
        let next_step = if finding.control.fix.is_some() && status == Status::Fail {
            Actor::Assistant
        } else if status == Status::Fail || status == Status::Unknown {
            Actor::Owner
        } else {
            Actor::Assistant
        };
        Self {
            id: finding.control.id.clone(),
            status,
            severity: SeverityJson::from(finding.control.severity),
            label: Label::for_control_id(&finding.control.id),
            title: finding.control.title.clone(),
            explanation,
            fix_id: finding.control.fix.clone(),
            next_step,
            detail: detail_raw.map(UntrustedText::from_raw),
        }
    }
}

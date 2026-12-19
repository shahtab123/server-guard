//! Must / Optional / Advanced labels from PLAN.md section 13.

use serde::{Deserialize, Serialize};

/// How important a finding is for the shield levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Label {
    /// Leaving it out puts the server at clear risk.
    Must,
    /// Worth it for many servers.
    Optional,
    /// Extra protection that needs care or knowledge.
    Advanced,
}

impl Label {
    /// Plain-words label for text reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Must => "Must",
            Self::Optional => "Optional",
            Self::Advanced => "Advanced",
        }
    }

    /// Label for a vps-ready control ID, following PLAN.md section 13.
    #[must_use]
    pub fn for_control_id(id: &str) -> Self {
        match id {
            // Login: keys only, root off, empty passwords, ban failures.
            "SSH-001" | "SSH-002" | "SSH-003" | "SSH-004" | "SSH-008" => Self::Must,
            // Hide SSH behind a private network.
            "SSH-009" => Self::Advanced,
            // Other SSH hardenings.
            "SSH-005" | "SSH-006" | "SSH-007" => Self::Optional,
            // Firewall default deny and Docker bypass.
            "FW-001" | "FW-002" => Self::Must,
            "FW-003" => Self::Optional,
            // Automatic security updates.
            "UPD-001" => Self::Must,
            "UPD-002" => Self::Optional,
            // Kernel / network sysctl: safe settings are Optional.
            id if id.starts_with("KRN-") || id.starts_with("NET-") => Self::Optional,
            "MAC-001" => Self::Optional,
            _ => Self::Optional,
        }
    }

    /// Label for a Guard-only finding ID.
    #[must_use]
    pub fn for_guard_id(id: &str) -> Self {
        match id {
            "EXP-KEV-001" | "EXP-DB-001" | "EXP-ADMIN-001" | "EXP-AI-001" | "EXP-SECRET-001"
            | "EXP-WEB-001" | "CONT-002" | "OS-001" | "ACCT-001" | "ACCT-003" | "PERS-001" => {
                Self::Must
            }
            _ => Self::Optional,
        }
    }
}

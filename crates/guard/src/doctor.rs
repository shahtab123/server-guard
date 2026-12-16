//! `guard doctor`: supported system, missing tools, what would stop a fix.

use serde::{Deserialize, Serialize};
use vps_ready::facts::{Facts, Init, OsFamily};

use crate::untrusted::UntrustedText;

/// One doctor note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorItem {
    /// Stable id.
    pub id: String,
    /// ok, warn, or block.
    pub level: DoctorLevel,
    /// Plain-words message.
    pub message: String,
    /// Optional untrusted detail from the host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<UntrustedText>,
}

/// How serious a doctor item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorLevel {
    /// Nothing blocking.
    Ok,
    /// Incomplete checks or a future fix may struggle.
    Warn,
    /// A later fix would refuse until this is resolved.
    Block,
}

/// Full doctor report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// Whether Guard check is supported on this OS family.
    pub supported: bool,
    /// OS pretty name or id.
    pub os: String,
    /// Init system.
    pub init: String,
    /// Whether the process appears to be root.
    pub root: bool,
    /// Items.
    pub items: Vec<DoctorItem>,
}

/// Builds a doctor report from facts and whether we are root.
#[must_use]
pub fn run_doctor(facts: &Facts, root: bool) -> DoctorReport {
    let mut items = Vec::new();
    let os_label = if !facts.os.pretty_name.is_empty() {
        facts.os.pretty_name.clone()
    } else if !facts.os.id.is_empty() {
        match &facts.os.version_id {
            Some(v) => format!("{} {v}", facts.os.id),
            None => facts.os.id.clone(),
        }
    } else {
        "unknown".into()
    };

    let debian_like = facts.os.family == OsFamily::Debian;
    let supported = debian_like;

    if supported {
        items.push(DoctorItem {
            id: "DOC-OS-001".into(),
            level: DoctorLevel::Ok,
            message: format!(
                "This looks like Debian or Ubuntu ({os_label}), which milestone 1 supports."
            ),
            detail: None,
        });
    } else {
        items.push(DoctorItem {
            id: "DOC-OS-001".into(),
            level: DoctorLevel::Block,
            message: format!(
                "This OS family is not in the milestone 1 support list (Debian 12/13, \
                 Ubuntu 22.04/24.04). Detected: {os_label}."
            ),
            detail: Some(UntrustedText::from_raw(&os_label)),
        });
    }

    if root {
        items.push(DoctorItem {
            id: "DOC-ROOT-001".into(),
            level: DoctorLevel::Ok,
            message: "Running as root, so firewall and sshd checks can run fully.".into(),
            detail: None,
        });
    } else {
        items.push(DoctorItem {
            id: "DOC-ROOT-001".into(),
            level: DoctorLevel::Warn,
            message: "Not running as root. Some checks will be unknown until you use sudo."
                .into(),
            detail: None,
        });
    }

    match &facts.init {
        Init::Systemd => items.push(DoctorItem {
            id: "DOC-INIT-001".into(),
            level: DoctorLevel::Ok,
            message: "Init is systemd.".into(),
            detail: None,
        }),
        other => items.push(DoctorItem {
            id: "DOC-INIT-001".into(),
            level: DoctorLevel::Warn,
            message: format!(
                "Init is {other}. Automatic update and some service checks expect systemd."
            ),
            detail: Some(UntrustedText::from_raw(&other.to_string())),
        }),
    }

    // What would stop a firewall fix (from base-review / PLAN).
    match facts.firewall_tools.ufw {
        Some(true) => items.push(DoctorItem {
            id: "DOC-FW-UFW".into(),
            level: DoctorLevel::Block,
            message: "ufw is enabled. Upstream vps-ready refuses to manage the firewall \
                 while ufw is active; a later Guard fix would be blocked until ufw is \
                 disabled or handled."
                .into(),
            detail: None,
        }),
        Some(false) => items.push(DoctorItem {
            id: "DOC-FW-UFW".into(),
            level: DoctorLevel::Ok,
            message: "ufw is installed but not enabled.".into(),
            detail: None,
        }),
        None => items.push(DoctorItem {
            id: "DOC-FW-UFW".into(),
            level: DoctorLevel::Ok,
            message: "ufw is not installed.".into(),
            detail: None,
        }),
    }

    match facts.firewall_tools.firewalld {
        Some(true) => items.push(DoctorItem {
            id: "DOC-FW-FIREWALLD".into(),
            level: DoctorLevel::Block,
            message: "firewalld is active or enabled. Upstream will not manage the \
                 firewall while it is; a later fix would stop here."
                .into(),
            detail: None,
        }),
        Some(false) => items.push(DoctorItem {
            id: "DOC-FW-FIREWALLD".into(),
            level: DoctorLevel::Ok,
            message: "firewalld is present but not active/enabled.".into(),
            detail: None,
        }),
        None => {}
    }

    if !facts.firewall_tools.nft {
        items.push(DoctorItem {
            id: "DOC-FW-NFT".into(),
            level: DoctorLevel::Warn,
            message: "`nft` was not found. Firewall checks need nftables.".into(),
            detail: None,
        });
    }

    if facts.virtualization.in_container() {
        items.push(DoctorItem {
            id: "DOC-VIRT-001".into(),
            level: DoctorLevel::Warn,
            message: "This looks like a container. Kernel settings belong to the host \
                 and are skipped; treat scores here as incomplete."
                .into(),
            detail: None,
        });
    }

    DoctorReport {
        supported,
        os: os_label,
        init: facts.init.to_string(),
        root,
        items,
    }
}

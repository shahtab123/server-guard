//! Personal profile: maps Guard findings to upstream modules.

use std::path::{Path, PathBuf};

/// Built-in Personal profile (no alerts).
pub const PERSONAL_TOML: &str = include_str!("../profiles/personal.toml");

/// Finding IDs each Personal module is expected to clear (from `guard check`).
pub fn findings_cleared_by(module_id: &str) -> &'static [&'static str] {
    match module_id {
        "user.admin" => &["SSH-001", "SSH-002", "SSH-003", "SSH-004"],
        "ssh.server" => &[
            "SSH-001", "SSH-002", "SSH-003", "SSH-004", "SSH-005", "SSH-006", "SSH-007",
        ],
        "firewall.inbound" => &[
            "FW-001",
            "FW-002",
            "FW-003",
            "EXP-DB-001",
            "EXP-ADMIN-001",
            "EXP-AI-001",
        ],
        "updates.auto" => &["UPD-001", "UPD-002"],
        "kernel.sysctl" => &[
            "KRN-001", "KRN-002", "KRN-003", "KRN-004", "KRN-005", "NET-001", "NET-002", "NET-003",
            "NET-004", "NET-005", "NET-007",
        ],
        "ssh.bruteforce" => &["SSH-008"],
        _ => &[],
    }
}

/// Modules in the Personal profile, in apply order.
pub const PERSONAL_MODULES: &[&str] = &[
    "user.admin",
    "ssh.server",
    "firewall.inbound",
    "kernel.sysctl",
    "updates.auto",
    "ssh.bruteforce",
];

/// Write the Personal profile to a temp path (or return embedded path helper).
pub fn personal_profile_path(dir: &Path) -> std::io::Result<PathBuf> {
    let path = dir.join("personal.toml");
    std::fs::write(&path, PERSONAL_TOML)?;
    Ok(path)
}

/// Resolve `--profile`: `personal` / `Personal` → embedded file in `dir`, else path/name as-is.
pub fn resolve_profile(name: Option<&str>, dir: &Path) -> anyhow::Result<String> {
    match name {
        None | Some("personal") | Some("Personal") | Some("PERSONAL") => {
            let p = personal_profile_path(dir)?;
            Ok(p.display().to_string())
        }
        Some(other) => Ok(other.to_owned()),
    }
}

//! Readable secrets and `.env` files (metadata only; never print contents).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use vps_ready::sys::{FileKind, Fs, SysError};

use crate::finding::{Actor, GuardFinding, SeverityJson, Status};
use crate::label::Label;
use crate::sanitize;
use crate::untrusted::UntrustedText;

/// Directories scanned for secret-like file names.
const SCAN_ROOTS: &[&str] = &[
    "/root",
    "/home",
    "/var/www",
    "/srv",
    "/opt",
    "/etc",
];

/// Max files reported in one finding.
const MAX_HITS: usize = 30;

/// Max directory entries walked overall.
const MAX_WALK: usize = 4000;

/// Finds world- or group-readable secret-like files by name and mode only.
#[must_use]
pub fn check(fs: &dyn Fs) -> GuardFinding {
    let id = "EXP-SECRET-001";
    let title = "Secrets and .env files are not readable by others".to_owned();

    let mut hits: BTreeSet<String> = BTreeSet::new();
    let mut walked = 0_usize;
    let mut errors = 0_usize;

    for root in SCAN_ROOTS {
        let path = Path::new(root);
        if !fs.exists(path) {
            continue;
        }
        walk(fs, path, 0, &mut walked, &mut errors, &mut hits);
        if hits.len() >= MAX_HITS || walked >= MAX_WALK {
            break;
        }
    }

    if errors > 0 && hits.is_empty() && walked == 0 {
        return GuardFinding {
            id: id.into(),
            status: Status::Unknown,
            severity: SeverityJson::High,
            label: Label::Must,
            title,
            explanation: "Could not read common folders to look for readable secrets. \
                 Run as root, or check permissions on /home and /var/www."
                .into(),
            fix_id: None,
            next_step: Actor::Owner,
            detail: None,
        };
    }

    if hits.is_empty() {
        return GuardFinding {
            id: id.into(),
            status: Status::Pass,
            severity: SeverityJson::High,
            label: Label::Must,
            title,
            explanation: format!(
                "Looked under common folders for .env files and key names that others can \
                 read. None stood out in this shallow scan ({walked} paths). This does not \
                 prove no secret is exposed."
            ),
            fix_id: None,
            next_step: Actor::Assistant,
            detail: None,
        };
    }

    let list: Vec<String> = hits.iter().cloned().collect();
    let joined = list.join(", ");
    GuardFinding {
        id: id.into(),
        status: Status::Fail,
        severity: SeverityJson::High,
        label: Label::Must,
        title,
        explanation: format!(
            "These paths look like secrets or .env files and are readable by group or \
             others (mode only; contents were not printed): {}. Tighten permissions \
             (for example chmod 600) and rotate anything that may have been read."
                ,
            sanitize::clean(&joined)
        ),
        fix_id: None,
        next_step: Actor::Owner,
        detail: Some(UntrustedText::from_raw(&joined)),
    }
}

fn walk(
    fs: &dyn Fs,
    dir: &Path,
    depth: u32,
    walked: &mut usize,
    errors: &mut usize,
    hits: &mut BTreeSet<String>,
) {
    if depth > 6 || *walked >= MAX_WALK || hits.len() >= MAX_HITS {
        return;
    }
    let entries = match fs.read_dir(dir) {
        Ok(e) => e,
        Err(SysError::Permission(_)) | Err(SysError::NotFound(_)) => {
            *errors = errors.saturating_add(1);
            return;
        }
        Err(_) => {
            *errors = errors.saturating_add(1);
            return;
        }
    };
    for path in entries {
        *walked = walked.saturating_add(1);
        if *walked >= MAX_WALK || hits.len() >= MAX_HITS {
            return;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        // Skip obvious noise and hostile-looking deep trees by name length.
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let meta = match fs.metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        match meta.kind {
            FileKind::Dir => {
                if name.starts_with('.') && depth > 0 {
                    continue;
                }
                walk(fs, &path, depth + 1, walked, errors, hits);
            }
            FileKind::File => {
                if is_secret_name(&name) && is_overexposed(meta.mode) {
                    hits.insert(sanitize::clean(&path.display().to_string()));
                }
            }
            FileKind::Symlink | FileKind::Other => {}
        }
    }
}

fn is_secret_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == ".env" || lower.starts_with(".env.") || lower.ends_with(".env") {
        return true;
    }
    if lower == "id_rsa"
        || lower == "id_ed25519"
        || lower == "id_ecdsa"
        || lower == "id_dsa"
        || lower.ends_with("_rsa")
        || lower.ends_with("_ed25519")
    {
        return true;
    }
    if lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
    {
        return true;
    }
    lower.contains("secret") || lower.contains("credentials") || lower == "shadow"
}

fn is_overexposed(mode: u32) -> bool {
    // Group or other can read.
    (mode & 0o044) != 0
}

/// Helper for tests: whether a path would be flagged by name alone.
#[must_use]
pub fn secret_name_for_test(path: &PathBuf) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(is_secret_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_env_and_keys() {
        assert!(is_secret_name(".env"));
        assert!(is_secret_name(".env.production"));
        assert!(is_secret_name("id_ed25519"));
        assert!(is_secret_name("server.pem"));
        assert!(!is_secret_name("readme.txt"));
    }

    #[test]
    fn mode_group_or_other_read() {
        assert!(is_overexposed(0o644));
        assert!(is_overexposed(0o640));
        assert!(!is_overexposed(0o600));
        assert!(!is_overexposed(0o400));
    }
}

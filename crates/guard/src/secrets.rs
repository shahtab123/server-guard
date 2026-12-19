//! Readable secrets and `.env` files (metadata only; never print contents).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use vps_ready::sys::{FileKind, FileMeta, Fs, SysError};

use crate::finding::{Actor, GuardFinding, SeverityJson, Status};
use crate::label::Label;
use crate::sanitize;
use crate::untrusted::UntrustedText;

/// Directories scanned for secret-like file names.
const SCAN_ROOTS: &[&str] = &["/root", "/home", "/var/www", "/srv", "/opt", "/etc"];

/// Max files reported in one finding.
const MAX_HITS: usize = 30;

/// Max directory entries walked overall.
const MAX_WALK: usize = 4000;

/// Max directory depth from a scan root.
const MAX_DEPTH: u32 = 6;

/// Walk outcome flags.
#[derive(Debug, Default)]
struct WalkState {
    hits: BTreeSet<String>,
    /// The same files with their exact paths (for the fix; `hits` is cleaned for display).
    raw: BTreeSet<PathBuf>,
    walked: usize,
    errors: usize,
    /// Depth, entry, or hit cap was reached before the tree was finished.
    limited: bool,
}

/// The exact paths of over-exposed secret-like files, for the fix, and whether the scan stopped early.
#[must_use]
pub fn overexposed_paths(fs: &dyn Fs) -> (Vec<PathBuf>, bool) {
    let mut state = WalkState::default();
    for root in SCAN_ROOTS {
        let path = Path::new(root);
        if !fs.exists(path) {
            continue;
        }
        walk(fs, path, 0, &mut state);
        if state.hits.len() >= MAX_HITS || state.walked >= MAX_WALK {
            state.limited = true;
            break;
        }
    }
    (state.raw.into_iter().collect(), state.limited)
}

/// Finds over-exposed secret-like files. Distro-default ownership (for example
/// `/etc/shadow` mode 640 root:shadow) passes; world-readable secrets fail.
/// Public certificate names are not flagged. Hitting a walk limit yields
/// unknown, never pass.
#[must_use]
pub fn check(fs: &dyn Fs) -> GuardFinding {
    let id = "EXP-SECRET-001";
    let title = "Secrets and .env files are not readable by others".to_owned();

    let mut state = WalkState::default();
    for root in SCAN_ROOTS {
        let path = Path::new(root);
        if !fs.exists(path) {
            continue;
        }
        walk(fs, path, 0, &mut state);
        if state.hits.len() >= MAX_HITS || state.walked >= MAX_WALK {
            state.limited = true;
            break;
        }
    }

    if state.errors > 0 && state.walked == 0 {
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

    if state.limited && state.hits.is_empty() {
        return GuardFinding {
            id: id.into(),
            status: Status::Unknown,
            severity: SeverityJson::High,
            label: Label::Must,
            title,
            explanation: format!(
                "The secrets scan stopped early (depth, entry count, or permission limits) \
                 after {} paths. It cannot say the server is clear.",
                state.walked
            ),
            fix_id: None,
            next_step: Actor::Owner,
            detail: None,
        };
    }

    if state.hits.is_empty() {
        return GuardFinding {
            id: id.into(),
            status: Status::Pass,
            severity: SeverityJson::High,
            label: Label::Must,
            title,
            explanation: format!(
                "Looked under common folders for .env files and private key names that \
                 others can read. None stood out in this scan ({} paths). Distro-default \
                 files such as /etc/shadow (640 root:shadow) are allowed. This does not \
                 prove no secret is exposed.",
                state.walked
            ),
            fix_id: None,
            next_step: Actor::Assistant,
            detail: None,
        };
    }

    let list: Vec<String> = state.hits.iter().cloned().collect();
    let listed = sanitize::format_item_list(&list);
    let limit_note = if state.limited {
        " The scan also hit a depth or count limit, so more may exist."
    } else {
        ""
    };
    GuardFinding {
        id: id.into(),
        status: Status::Fail,
        severity: SeverityJson::High,
        label: Label::Must,
        title,
        explanation: format!(
            "These paths look like secrets or .env files and are readable beyond a safe \
             default (contents were not printed):{limit_note}\n{listed}\nTighten \
             permissions (for example chmod 600) and rotate anything that may have been read."
        ),
        fix_id: None,
        next_step: Actor::Owner,
        detail: Some(UntrustedText::from_raw(&list.join("\n"))),
    }
}

fn walk(fs: &dyn Fs, dir: &Path, depth: u32, state: &mut WalkState) {
    if depth > MAX_DEPTH {
        state.limited = true;
        return;
    }
    if state.walked >= MAX_WALK || state.hits.len() >= MAX_HITS {
        state.limited = true;
        return;
    }
    let entries = match fs.read_dir(dir) {
        Ok(e) => e,
        Err(SysError::Permission(_)) | Err(SysError::NotFound(_)) => {
            state.errors = state.errors.saturating_add(1);
            state.limited = true;
            return;
        }
        Err(_) => {
            state.errors = state.errors.saturating_add(1);
            state.limited = true;
            return;
        }
    };
    for path in entries {
        state.walked = state.walked.saturating_add(1);
        if state.walked >= MAX_WALK || state.hits.len() >= MAX_HITS {
            state.limited = true;
            return;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let meta = match fs.metadata(&path) {
            Ok(m) => m,
            Err(_) => {
                state.errors = state.errors.saturating_add(1);
                continue;
            }
        };
        match meta.kind {
            FileKind::Dir => {
                if name.starts_with('.') && depth > 0 {
                    continue;
                }
                walk(fs, &path, depth + 1, state);
            }
            FileKind::File => {
                if is_secret_name(&name) && is_overexposed(&path, &meta) {
                    state.raw.insert(path.clone());
                    state
                        .hits
                        .insert(sanitize::clean(&path.display().to_string()));
                }
            }
            FileKind::Symlink | FileKind::Other => {}
        }
    }
}

fn is_secret_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if is_public_certificate_name(&lower) {
        return false;
    }
    // Templates hold placeholders, not real values.
    if [".example", ".sample", ".template", ".dist", ".tpl"]
        .iter()
        .any(|e| lower.ends_with(e))
    {
        return false;
    }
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
    // Files where people and AI tools keep logins in plain text.
    if matches!(
        lower.as_str(),
        ".claude.json"
            | "mcp.json"
            | ".npmrc"
            | ".pypirc"
            | ".git-credentials"
            | ".netrc"
            | ".pgpass"
            | ".my.cnf"
    ) {
        return true;
    }
    if lower.ends_with(".key") || lower.ends_with(".p12") || lower.ends_with(".pfx") {
        return true;
    }
    if lower.ends_with(".pem") {
        // Private-looking PEM names only; public cert PEMs are filtered above.
        return lower.contains("priv") || lower.contains("key") || lower.contains("secret");
    }
    // Program source, tests and docs that merely have "secret" in their name hold no secret.
    if [
        ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".rs", ".go", ".rb", ".php", ".java",
        ".c", ".h", ".md", ".txt", ".html", ".css", ".map", ".d.ts",
    ]
    .iter()
    .any(|e| lower.ends_with(e))
    {
        return false;
    }
    lower.contains("secret")
        || lower.contains("credentials")
        || lower == "shadow"
        || lower == "gshadow"
        || lower == "shadow-"
        || lower == "gshadow-"
}

fn is_public_certificate_name(lower: &str) -> bool {
    lower.ends_with(".crt")
        || lower.ends_with(".cer")
        || lower == "cert.pem"
        || lower == "fullchain.pem"
        || lower == "chain.pem"
        || lower == "cacert.pem"
        || lower == "ca.pem"
        || lower.ends_with("-cert.pem")
        || lower.ends_with("_cert.pem")
}

/// World-readable secrets always fail. Group-readable root-owned distro
/// defaults (shadow family under /etc) pass. Other group-readable secrets fail.
fn is_overexposed(path: &Path, meta: &FileMeta) -> bool {
    let world = (meta.mode & 0o004) != 0;
    if world {
        return true;
    }
    let group = (meta.mode & 0o040) != 0;
    if !group {
        return false;
    }
    if meta.uid == 0 && is_distro_default_secret_path(path) {
        return false;
    }
    true
}

fn is_distro_default_secret_path(path: &Path) -> bool {
    matches!(
        path.to_str(),
        Some("/etc/shadow")
            | Some("/etc/gshadow")
            | Some("/etc/shadow-")
            | Some("/etc/gshadow-")
            | Some("/etc/security/opasswd")
    ) || path.starts_with("/etc/ssl/private")
}

/// Helper for tests: whether a path would be flagged by name alone.
#[must_use]
pub fn secret_name_for_test(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(is_secret_name)
}

/// Test helper for ownership rules.
#[must_use]
pub fn overexposed_for_test(path: &Path, mode: u32, uid: u32, gid: u32) -> bool {
    let _ = gid;
    is_overexposed(
        path,
        &FileMeta {
            kind: FileKind::File,
            len: 0,
            mode,
            uid,
            gid,
            nlink: 1,
            mtime: 0,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_env_and_keys() {
        assert!(is_secret_name(".env"));
        assert!(is_secret_name(".env.production"));
        assert!(is_secret_name("id_ed25519"));
        assert!(is_secret_name("privkey.pem"));
        assert!(!is_secret_name("readme.txt"));
        assert!(!is_secret_name("fullchain.pem"));
        assert!(!is_secret_name("cert.pem"));
        assert!(!is_secret_name("site.crt"));
        assert!(!is_secret_name(".env.example"));
        assert!(!is_secret_name("secrets.ts"));
        assert!(!is_secret_name("secret.test.ts"));
        assert!(is_secret_name("app-secrets.json"));
    }

    #[test]
    fn recognises_files_where_logins_are_kept_in_plain_text() {
        for n in [
            ".claude.json",
            "mcp.json",
            ".npmrc",
            ".netrc",
            ".git-credentials",
            ".pgpass",
        ] {
            assert!(is_secret_name(n), "{n}");
        }
        assert!(!is_secret_name("package.json"));
    }

    #[test]
    fn stock_shadow_640_root_passes() {
        assert!(!overexposed_for_test(
            Path::new("/etc/shadow"),
            0o640,
            0,
            42
        ));
    }

    #[test]
    fn world_readable_shadow_fails() {
        assert!(overexposed_for_test(Path::new("/etc/shadow"), 0o644, 0, 42));
    }

    #[test]
    fn group_readable_env_not_root_fails() {
        assert!(overexposed_for_test(
            Path::new("/var/www/.env"),
            0o640,
            33,
            33
        ));
    }

    #[test]
    fn mode_600_passes() {
        assert!(!overexposed_for_test(
            Path::new("/var/www/.env"),
            0o600,
            33,
            33
        ));
    }
}

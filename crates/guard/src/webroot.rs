//! Web server checks: files that must not sit in a public web folder, and a web server that tells everyone its version.
//!
//! Only names and settings are read, never file contents.

use std::path::Path;

use vps_ready::sys::{FileKind, Fs};

use crate::finding::{Actor, GuardFinding, SeverityJson, Status};
use crate::label::Label;
use crate::sanitize;
use crate::untrusted::UntrustedText;

/// Folders web servers commonly serve from.
const WEB_ROOTS: &[&str] = &["/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html"];
const MAX_DEPTH: u32 = 4;
const MAX_WALK: usize = 5000;
const MAX_HITS: usize = 25;

/// Whether a name in a web folder is something visitors should never be able to download.
#[must_use]
pub fn risky_name(name: &str, is_dir: bool) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if is_dir {
        return matches!(lower.as_str(), ".git" | ".svn" | ".hg").then_some("source code history");
    }
    if lower == ".env" || lower.starts_with(".env.") {
        return Some("settings and passwords");
    }
    if matches!(
        lower.as_str(),
        ".htpasswd" | "id_rsa" | "id_ed25519" | ".git-credentials" | ".npmrc"
    ) {
        return Some("a login or key");
    }
    if matches!(lower.as_str(), "phpinfo.php" | "info.php" | "test.php") {
        return Some("a page that shows server details");
    }
    if lower.contains("wp-config") && lower != "wp-config.php" {
        return Some("a copy of the site settings");
    }
    if lower.ends_with(".sql") || lower.ends_with(".sql.gz") || lower.ends_with(".dump") {
        return Some("a database copy");
    }
    if lower.ends_with(".bak")
        || lower.ends_with(".old")
        || lower.ends_with(".orig")
        || lower.ends_with(".swp")
        || lower.ends_with('~')
    {
        return Some("a leftover copy of a file");
    }
    if (lower.ends_with(".zip")
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".tgz")
        || lower.ends_with(".tar"))
        && ["backup", "dump", "site", "www", "db", "database"]
            .iter()
            .any(|w| lower.contains(w))
    {
        return Some("a backup archive");
    }
    None
}

#[derive(Default)]
struct State {
    walked: usize,
    hits: Vec<String>,
    limited: bool,
}

fn walk(fs: &dyn Fs, dir: &Path, depth: u32, st: &mut State) {
    if depth > MAX_DEPTH {
        st.limited = true;
        return;
    }
    let Ok(entries) = fs.read_dir(dir) else {
        return;
    };
    for p in entries {
        st.walked += 1;
        if st.walked >= MAX_WALK || st.hits.len() >= MAX_HITS {
            st.limited = true;
            return;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
            continue;
        };
        let Ok(meta) = fs.metadata(&p) else { continue };
        let is_dir = meta.kind == FileKind::Dir;
        if let Some(why) = risky_name(&name, is_dir) {
            st.hits.push(format!(
                "{}  ({why})",
                sanitize::clean(&p.display().to_string())
            ));
        } else if is_dir && !matches!(name.as_str(), "node_modules" | "vendor") {
            walk(fs, &p, depth + 1, st);
        }
    }
}

/// `EXP-WEB-001`: no repository folders, settings files, database copies or backups in a web folder.
#[must_use]
pub fn check_files(fs: &dyn Fs) -> GuardFinding {
    let id = "EXP-WEB-001";
    let title = "No private files in web folders".to_owned();
    let roots: Vec<&str> = WEB_ROOTS
        .iter()
        .copied()
        .filter(|r| fs.exists(Path::new(r)))
        .collect();
    let mk = |status, explanation: String, detail: Option<UntrustedText>| GuardFinding {
        id: id.into(),
        status,
        severity: SeverityJson::High,
        label: Label::Must,
        title: title.clone(),
        explanation,
        fix_id: None,
        next_step: if status == Status::Fail {
            Actor::Owner
        } else {
            Actor::Assistant
        },
        detail,
    };
    if roots.is_empty() {
        return mk(Status::Skip, "No web folder was found (/var/www, /srv/www, /srv/http), so there is nothing to look at.".into(), None);
    }
    let mut st = State::default();
    for r in roots {
        walk(fs, Path::new(r), 0, &mut st);
    }
    if st.hits.is_empty() {
        let note = if st.limited {
            " The scan stopped early, so this does not prove the folders are clean."
        } else {
            ""
        };
        return mk(
            Status::Pass,
            format!(
                "Looked through the web folders ({} entries) for repository folders, .env files, database copies and backups. None found.{note}",
                st.walked
            ),
            None,
        );
    }
    let detail = UntrustedText::from_raw(&st.hits.join("\n"));
    mk(
        Status::Fail,
        format!(
            "Anyone who knows or guesses the address can download these, if your web server serves that folder (names only were read):\n{}\nMove them out of the web folder and change any password or key that was inside.",
            sanitize::format_item_list(&st.hits)
        ),
        Some(detail),
    )
}

/// True when a setting appears on a line that is not a comment.
fn has_setting(text: &str, key: &str, value_prefix: &str) -> bool {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .any(|l| {
            let mut it = l.trim_end_matches(';').split_whitespace();
            it.next().is_some_and(|k| k.eq_ignore_ascii_case(key))
                && it
                    .next()
                    .is_some_and(|v| v.to_ascii_lowercase().starts_with(value_prefix))
        })
}

fn read_all(fs: &dyn Fs, paths: &[&str], dirs: &[&str]) -> String {
    let mut out = String::new();
    let mut files: Vec<std::path::PathBuf> = paths.iter().map(std::path::PathBuf::from).collect();
    for d in dirs {
        if let Ok(list) = fs.read_dir(Path::new(d)) {
            files.extend(list);
        }
    }
    for f in files {
        if let Ok(b) = fs.read(&f) {
            out.push_str(&String::from_utf8_lossy(&b));
            out.push('\n');
        }
    }
    out
}

/// `WEB-001`: the web server does not announce its version.
#[must_use]
pub fn check_tokens(fs: &dyn Fs) -> GuardFinding {
    let id = "WEB-001";
    let title = "Web server does not announce its version".to_owned();
    let nginx = fs.exists(Path::new("/etc/nginx/nginx.conf"));
    let apache = fs.exists(Path::new("/etc/apache2/apache2.conf"));
    let mk = |status, explanation: &str| GuardFinding {
        id: id.into(),
        status,
        severity: SeverityJson::Low,
        label: Label::Optional,
        title: title.clone(),
        explanation: explanation.into(),
        fix_id: None,
        next_step: Actor::Owner,
        detail: None,
    };
    if !nginx && !apache {
        return mk(Status::Skip, "Neither nginx nor Apache is installed here.");
    }
    let mut bad = Vec::new();
    if nginx {
        let t = read_all(
            fs,
            &["/etc/nginx/nginx.conf"],
            &["/etc/nginx/conf.d", "/etc/nginx/sites-enabled"],
        );
        if !has_setting(&t, "server_tokens", "off") {
            bad.push("nginx: add `server_tokens off;` to the http block");
        }
    }
    if apache {
        let t = read_all(
            fs,
            &["/etc/apache2/apache2.conf"],
            &["/etc/apache2/conf-enabled"],
        );
        if !has_setting(&t, "ServerTokens", "prod") {
            bad.push("Apache: set `ServerTokens Prod`");
        }
    }
    if bad.is_empty() {
        mk(
            Status::Pass,
            "The web server does not tell visitors which version it is, so a scanner cannot pick it out by version.",
        )
    } else {
        mk(
            Status::Fail,
            &format!(
                "The web server tells every visitor its version, which helps attackers choose an exploit. {}.",
                bad.join("; ")
            ),
        )
    }
}

fn web_text(fs: &dyn Fs) -> (bool, bool, String, String) {
    let nginx = fs.exists(Path::new("/etc/nginx/nginx.conf"));
    let apache = fs.exists(Path::new("/etc/apache2/apache2.conf"));
    let n = if nginx {
        read_all(
            fs,
            &["/etc/nginx/nginx.conf"],
            &["/etc/nginx/conf.d", "/etc/nginx/sites-enabled"],
        )
    } else {
        String::new()
    };
    let a = if apache {
        read_all(
            fs,
            &["/etc/apache2/apache2.conf"],
            &[
                "/etc/apache2/conf-enabled",
                "/etc/apache2/sites-enabled",
                "/etc/apache2/mods-enabled",
            ],
        )
    } else {
        String::new()
    };
    (nginx, apache, n, a)
}

fn web_finding(
    id: &str,
    title: &str,
    sev: SeverityJson,
    status: Status,
    text: String,
) -> GuardFinding {
    GuardFinding {
        id: id.into(),
        status,
        severity: sev,
        label: Label::Optional,
        title: title.into(),
        explanation: text,
        fix_id: None,
        next_step: Actor::Owner,
        detail: None,
    }
}

fn code_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
}

/// Whether Apache `Options` lines switch folder listings on.
#[must_use]
pub fn apache_lists_folders(text: &str) -> bool {
    code_lines(text).any(|l| {
        let mut it = l.split_whitespace();
        it.next().is_some_and(|k| k.eq_ignore_ascii_case("options"))
            && it.any(|t| t.eq_ignore_ascii_case("indexes") || t.eq_ignore_ascii_case("+indexes"))
    })
}

/// `WEB-002`: the web server does not list the files in a folder.
#[must_use]
pub fn check_listing(fs: &dyn Fs) -> GuardFinding {
    let (id, title) = ("WEB-002", "The web server does not list folder contents");
    let (nginx, apache, n, a) = web_text(fs);
    if !nginx && !apache {
        return web_finding(
            id,
            title,
            SeverityJson::Medium,
            Status::Skip,
            "Neither nginx nor Apache is installed here.".into(),
        );
    }
    let mut bad = Vec::new();
    if nginx
        && code_lines(&n).any(|l| {
            let t: Vec<&str> = l
                .split(|c: char| c.is_whitespace() || matches!(c, ';' | '{' | '}'))
                .filter(|x| !x.is_empty())
                .collect();
            t.windows(2).any(|w| w[0] == "autoindex" && w[1] == "on")
        })
    {
        bad.push("nginx has `autoindex on;`");
    }
    if apache && apache_lists_folders(&a) {
        bad.push("Apache has `Options Indexes`");
    }
    if bad.is_empty() {
        web_finding(
            id,
            title,
            SeverityJson::Medium,
            Status::Pass,
            "Visitors cannot browse the files in a folder.".into(),
        )
    } else {
        web_finding(
            id,
            title,
            SeverityJson::Medium,
            Status::Fail,
            format!(
                "Anyone can browse a folder that has no index page and may find backups or private files: {}. Turn it off unless this is a download area on purpose.",
                bad.join("; ")
            ),
        )
    }
}

/// The old protocol versions an Apache `SSLProtocol` line leaves switched on.
#[must_use]
pub fn apache_old_protocols(text: &str) -> Vec<&'static str> {
    let mut on: Vec<&'static str> = Vec::new();
    let Some(line) = code_lines(text)
        .filter(|l| {
            l.split_whitespace()
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case("sslprotocol"))
        })
        .last()
    else {
        return on;
    };
    for t in line.split_whitespace().skip(1) {
        let (neg, name) = match t.strip_prefix('-') {
            Some(n) => (true, n),
            None => (false, t.trim_start_matches('+')),
        };
        let set: &[&'static str] = match name.to_ascii_lowercase().as_str() {
            "all" => &["TLSv1", "TLSv1.1"],
            "tlsv1" => &["TLSv1"],
            "tlsv1.1" => &["TLSv1.1"],
            "sslv3" => &["SSLv3"],
            _ => &[],
        };
        for s in set {
            if neg {
                on.retain(|x| x != s);
            } else if !on.contains(s) {
                on.push(s);
            }
        }
    }
    on
}

/// `WEB-003`: the web server refuses outdated encryption (SSLv3, TLS 1.0, TLS 1.1).
#[must_use]
pub fn check_tls(fs: &dyn Fs) -> GuardFinding {
    let (id, title) = ("WEB-003", "The web server refuses outdated encryption");
    let (nginx, apache, n, a) = web_text(fs);
    if !nginx && !apache {
        return web_finding(
            id,
            title,
            SeverityJson::Medium,
            Status::Skip,
            "Neither nginx nor Apache is installed here.".into(),
        );
    }
    let mut bad: Vec<String> = Vec::new();
    if nginx {
        for l in code_lines(&n) {
            let mut it = l.trim_end_matches(';').split_whitespace();
            if it.next().is_some_and(|k| k == "ssl_protocols") {
                let old: Vec<&str> = it
                    .filter(|t| matches!(*t, "SSLv3" | "TLSv1" | "TLSv1.1"))
                    .collect();
                if !old.is_empty() {
                    bad.push(format!("nginx allows {}", old.join(", ")));
                }
            }
        }
    }
    if apache {
        let old = apache_old_protocols(&a);
        if !old.is_empty() {
            bad.push(format!("Apache allows {}", old.join(", ")));
        }
    }
    bad.dedup();
    if bad.is_empty() {
        web_finding(
            id,
            title,
            SeverityJson::Medium,
            Status::Pass,
            "No outdated encryption versions are switched on in the web server settings.".into(),
        )
    } else {
        web_finding(
            id,
            title,
            SeverityJson::Medium,
            Status::Fail,
            format!(
                "Old encryption versions can be broken and browsers no longer need them: {}. Allow only TLS 1.2 and 1.3.",
                bad.join("; ")
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vps_ready::sys::fake::FakeFs;

    #[test]
    fn risky_names_are_found_and_normal_ones_are_not() {
        for (n, d) in [
            (".git", true),
            (".env", false),
            (".env.production", false),
            ("dump.sql", false),
            ("index.php.bak", false),
            ("site-backup.zip", false),
            ("phpinfo.php", false),
            ("wp-config.php.old", false),
        ] {
            assert!(risky_name(n, d).is_some(), "{n}");
        }
        for (n, d) in [
            ("index.html", false),
            ("wp-config.php", false),
            ("css", true),
            ("photos.zip", false),
            (".github", true),
            ("app.js", false),
        ] {
            assert!(risky_name(n, d).is_none(), "{n}");
        }
    }

    #[test]
    fn a_web_folder_with_a_git_directory_and_env_fails_and_lists_them() {
        let fs = FakeFs::new()
            .with_file("/var/www/html/index.html", "x")
            .with_file("/var/www/html/.env", "SECRET=1")
            .with_file("/var/www/html/.git/config", "x")
            .with_file("/var/www/html/assets/app.js", "x");
        let f = check_files(&fs);
        assert_eq!(f.status, Status::Fail);
        assert!(
            f.explanation.contains("/var/www/html/.env")
                && f.explanation.contains("/var/www/html/.git")
        );
        assert!(
            !f.explanation.contains("SECRET=1"),
            "contents are never read"
        );
    }

    #[test]
    fn clean_and_missing_web_folders() {
        let clean = FakeFs::new().with_file("/var/www/html/index.html", "x");
        assert_eq!(check_files(&clean).status, Status::Pass);
        assert_eq!(check_files(&FakeFs::new()).status, Status::Skip);
    }

    #[test]
    fn nginx_tokens_setting_is_read_without_comments() {
        let off =
            FakeFs::new().with_file("/etc/nginx/nginx.conf", "http {\n  server_tokens off;\n}\n");
        assert_eq!(check_tokens(&off).status, Status::Pass);
        let commented = FakeFs::new().with_file(
            "/etc/nginx/nginx.conf",
            "http {\n  # server_tokens off;\n}\n",
        );
        assert_eq!(check_tokens(&commented).status, Status::Fail);
        assert_eq!(check_tokens(&FakeFs::new()).status, Status::Skip);
        let apache = FakeFs::new()
            .with_file("/etc/apache2/apache2.conf", "x")
            .with_file(
                "/etc/apache2/conf-enabled/security.conf",
                "ServerTokens Prod\n",
            );
        assert_eq!(check_tokens(&apache).status, Status::Pass);
    }

    #[test]
    fn listing_and_old_tls_are_found() {
        use vps_ready::sys::fake::FakeFs;
        let n = FakeFs::new()
            .with_file(
                "/etc/nginx/nginx.conf",
                "http {\n # autoindex on;\n ssl_protocols TLSv1 TLSv1.2 TLSv1.3;\n}\n",
            )
            .with_file(
                "/etc/nginx/sites-enabled/a",
                "server { location /d { autoindex on; } }\n",
            );
        assert_eq!(check_listing(&n).status, Status::Fail);
        assert_eq!(check_tls(&n).status, Status::Fail);
        let good = FakeFs::new().with_file(
            "/etc/nginx/nginx.conf",
            "http {\n autoindex off;\n ssl_protocols TLSv1.2 TLSv1.3;\n}\n",
        );
        assert_eq!(check_listing(&good).status, Status::Pass);
        assert_eq!(check_tls(&good).status, Status::Pass);
        assert_eq!(check_tls(&FakeFs::new()).status, Status::Skip);
        assert!(
            apache_lists_folders(
                "<Directory /var/www>\n Options Indexes FollowSymLinks\n</Directory>"
            ) && !apache_lists_folders("Options -Indexes\n")
        );
        assert_eq!(
            apache_old_protocols("SSLProtocol all -SSLv3"),
            vec!["TLSv1", "TLSv1.1"]
        );
        assert!(apache_old_protocols("SSLProtocol all -TLSv1 -TLSv1.1").is_empty());
        assert_eq!(
            apache_old_protocols("# SSLProtocol TLSv1\n"),
            Vec::<&str>::new()
        );
    }
}

//! `guard https`: put your app on a real https address without touching a config file.
//!
//! The "Easy HTTPS" add-on installs Caddy from your distribution. Caddy fetches and renews the
//! certificate by itself. Guard writes one small file per site that passes visitors on to an app
//! that listens on this same server (127.0.0.1) and adds basic safety headers.

use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::sanitize;

/// Where Guard's site files live (the Caddyfile imports this folder).
pub const DIR: &str = "/etc/caddy/conf.d";
const CADDY: &str = "/usr/bin/caddy";

/// A domain like `app.example.com`: lower case letters, digits, hyphens and at least one dot.
#[must_use]
pub fn valid_domain(d: &str) -> bool {
    if d.is_empty() || d.len() > 253 || d.starts_with('.') || d.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = d.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
        // an address like 1.2.3.4 is not a name Caddy can get a certificate for
        && !labels.last().is_some_and(|t| t.chars().all(|c| c.is_ascii_digit()))
}

/// The app's port: any port except the ones Guard and Caddy use themselves.
#[must_use]
pub fn valid_port(p: u16) -> bool {
    p != 0 && !matches!(p, 22 | 80 | 443 | 2019 | 7420)
}

/// The Caddy site text for one domain.
#[must_use]
pub fn site_text(domain: &str, port: u16) -> String {
    format!(
        "# Written by Guard. Remove it with: guard https remove {domain}\n\
         {domain} {{\n\
         \treverse_proxy 127.0.0.1:{port}\n\
         \theader {{\n\
         \t\tStrict-Transport-Security \"max-age=31536000\"\n\
         \t\tX-Content-Type-Options nosniff\n\
         \t\tReferrer-Policy strict-origin-when-cross-origin\n\
         \t\t-Server\n\
         \t}}\n\
         }}\n"
    )
}

fn path_for(domain: &str) -> String {
    format!("{DIR}/guard-{domain}.caddy")
}

/// Sites Guard set up: `(domain, port)`.
#[must_use]
pub fn list_in(dir: &Path) -> Vec<(String, u16)> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(domain) = name
            .strip_prefix("guard-")
            .and_then(|n| n.strip_suffix(".caddy"))
        else {
            continue;
        };
        if !valid_domain(domain) || !e.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let text = std::fs::read_to_string(e.path()).unwrap_or_default();
        let port = text.lines().find_map(|l| {
            l.trim()
                .strip_prefix("reverse_proxy 127.0.0.1:")?
                .trim()
                .parse::<u16>()
                .ok()
        });
        if let Some(p) = port {
            out.push((domain.to_owned(), p));
        }
    }
    out.sort();
    out
}

fn caddy(args: &[&str]) -> Result<String, String> {
    let out = Command::new(CADDY)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(text)
    } else {
        Err(sanitize::clean(
            text.lines().last().unwrap_or("caddy failed"),
        ))
    }
}

fn reload() -> Result<(), String> {
    let st = Command::new("/usr/bin/systemctl")
        .args(["reload", "caddy"])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .status()
        .map_err(|e| e.to_string())?;
    if st.success() {
        Ok(())
    } else {
        Err("Caddy would not reload.".into())
    }
}

/// Adds or replaces a site. The change is undone if Caddy does not accept the whole config.
pub fn add(domain: &str, port: u16) -> Result<(), String> {
    use std::io::Write as _;
    if !Path::new(CADDY).exists() {
        return Err("Easy HTTPS is not installed. Add it from the Add-ons page first.".into());
    }
    if !valid_domain(domain) {
        return Err(
            "Use a name like app.example.com (lower case letters, digits, hyphens and a dot)."
                .into(),
        );
    }
    if !valid_port(port) {
        return Err("Use the port your app listens on (not 22, 80, 443, 2019 or 7420).".into());
    }
    let path = path_for(domain);
    let old = std::fs::read(&path).ok();
    std::fs::create_dir_all(DIR).map_err(|e| e.to_string())?;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o644)
        .open(&path)
        .map_err(|e| e.to_string())?;
    f.write_all(site_text(domain, port).as_bytes())
        .map_err(|e| e.to_string())?;
    drop(f);
    let undo = |old: &Option<Vec<u8>>| match old {
        Some(b) => {
            let _ = std::fs::write(&path, b);
        }
        None => {
            let _ = std::fs::remove_file(&path);
        }
    };
    if let Err(e) = caddy(&[
        "validate",
        "--config",
        "/etc/caddy/Caddyfile",
        "--adapter",
        "caddyfile",
    ]) {
        undo(&old);
        return Err(format!("Caddy did not accept it, so nothing changed: {e}"));
    }
    if let Err(e) = reload() {
        undo(&old);
        let _ = reload();
        return Err(e);
    }
    Ok(())
}

/// Removes a site Guard set up.
pub fn remove(domain: &str) -> Result<(), String> {
    if !valid_domain(domain) {
        return Err("That is not a site name.".into());
    }
    let path = path_for(domain);
    if !Path::new(&path).is_file() {
        return Err("Guard did not set up that site.".into());
    }
    std::fs::remove_file(&path).map_err(|e| e.to_string())?;
    reload()
}

/// `sudo guard https list | add <domain> <port> | remove <domain>`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match a.as_slice() {
        ["list"] => {
            let sites = list_in(Path::new(DIR));
            if sites.is_empty() {
                println!("No sites set up.");
            }
            for (d, p) in sites {
                println!("{d}  ->  127.0.0.1:{p}");
            }
            return Ok(0);
        }
        ["add", domain, port] => match port.parse::<u16>() {
            Ok(p) => add(domain, p).map(|()| {
                format!(
                    "Done. https://{domain} now reaches your app on port {p}.\nThe name must point to this server in DNS, and ports 80 and 443 must be open, or the certificate cannot be issued."
                )
            }),
            Err(_) => Err("The port must be a number.".to_owned()),
        },
        ["remove", domain] => remove(domain).map(|()| format!("Removed {domain}.")),
        _ => anyhow::bail!("usage: guard https list | add <domain> <port> | remove <domain>"),
    };
    match result {
        Ok(t) => {
            println!("{t}");
            Ok(0)
        }
        Err(e) => {
            println!("{e}");
            Ok(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_are_strict() {
        for ok in ["app.example.com", "a-b.example.co.uk", "x1.io"] {
            assert!(valid_domain(ok), "{ok}");
        }
        for bad in [
            "",
            "localhost",
            "Example.com",
            "a b.com",
            "a.com\nb.com",
            "a.com {",
            "1.2.3.4",
            "-a.com",
            "a-.com",
            ".a.com",
            "a.com.",
            "a..com",
            "*.example.com",
            "a.com/x",
            "a_b.com",
            "é.com",
        ] {
            assert!(!valid_domain(bad), "{bad}");
        }
        assert!(!valid_domain(&format!("{}.com", "a".repeat(64))));
    }

    #[test]
    fn ports_that_guard_and_caddy_use_are_refused() {
        for p in [0, 22, 80, 443, 2019, 7420] {
            assert!(!valid_port(p), "{p}");
        }
        assert!(valid_port(3000) && valid_port(8080));
    }

    #[test]
    fn site_text_reaches_only_this_server_and_sets_headers() {
        let t = site_text("app.example.com", 3000);
        assert!(t.contains("app.example.com {") && t.contains("reverse_proxy 127.0.0.1:3000"));
        assert!(
            t.contains("Strict-Transport-Security")
                && t.contains("nosniff")
                && t.contains("-Server")
        );
    }

    #[test]
    fn listing_reads_only_guards_own_files() {
        let d = std::env::temp_dir().join(format!("guard-https-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("guard-app.example.com.caddy"),
            site_text("app.example.com", 3000),
        )
        .unwrap();
        std::fs::write(d.join("other.caddy"), site_text("x.example.com", 1)).unwrap();
        std::fs::write(
            d.join("guard-bad name.caddy"),
            site_text("y.example.com", 2),
        )
        .unwrap();
        assert_eq!(list_in(&d), vec![("app.example.com".to_owned(), 3000)]);
        let _ = std::fs::remove_dir_all(&d);
    }
}

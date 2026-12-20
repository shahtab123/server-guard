//! Website check: looks at the websites this server hosts, and only those.
//!
//! The list of names comes from this server's own web configuration (Caddy, nginx, Apache). Guard
//! refuses any other name. Every request is forced to `127.0.0.1` with curl's `--resolve`, so it
//! reaches this machine whatever DNS says, follows no redirect, and sends nothing to a third party.
//! The only lookup that asks a DNS server is the "where does the name point" line, and it is
//! skipped in offline mode. The idea comes from the open-source web-check project (MIT); none of
//! its code is used.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::https::valid_domain;
use crate::sanitize;

const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const MAX_CONF: u64 = 1_000_000;
const MARK: &str = "@@GUARD@@";
const SEC14: &str = "1209600";

/// One line of a result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    /// `Must`, `Optional` or `Advanced`.
    pub label: String,
    /// `ok`, `problem`, `info` or `unknown`.
    pub state: String,
    /// One short line.
    pub title: String,
    /// Plain-word explanation.
    pub detail: String,
}

/// The result for one site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// The site name.
    pub site: String,
    /// What was found.
    pub items: Vec<Item>,
}

fn item(label: &str, state: &str, title: &str, detail: &str) -> Item {
    Item {
        label: label.into(),
        state: state.into(),
        title: sanitize::clean(title),
        detail: sanitize::clean(detail),
    }
}

// ---------- which names belong to this server ----------

fn add(out: &mut Vec<String>, raw: &str) {
    let n = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if valid_domain(&n) && !out.contains(&n) {
        out.push(n);
    }
}

/// Names in a Caddyfile: the address line of each top-level block.
#[must_use]
pub fn caddy_names(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    for line in text.lines() {
        let l = line.trim();
        if depth == 0
            && !l.is_empty()
            && !l.starts_with('#')
            && !l.starts_with("import")
            && l != "{"
        {
            let head = l.trim_end_matches('{').trim();
            for tok in head.split([',', ' ', '\t']).filter(|t| !t.is_empty()) {
                let t = tok
                    .trim_start_matches("https://")
                    .trim_start_matches("http://");
                let t = t.split(':').next().unwrap_or("");
                if !t.contains('*') && !t.contains('{') {
                    add(&mut out, t);
                }
            }
        }
        depth += i32::try_from(l.matches('{').count()).unwrap_or(0);
        depth -= i32::try_from(l.matches('}').count()).unwrap_or(0);
        depth = depth.max(0);
    }
    out
}

/// Names after `server_name` in nginx.
#[must_use]
pub fn nginx_names(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for stmt in text.split([';', '{', '}', '\n']) {
        let l = stmt.trim();
        if let Some(rest) = l.strip_prefix("server_name")
            && rest.starts_with([' ', '\t'])
        {
            for t in rest.split_whitespace() {
                if !t.contains('*') && !t.starts_with('~') {
                    add(&mut out, t);
                }
            }
        }
    }
    out
}

/// Names after `ServerName` and `ServerAlias` in Apache.
#[must_use]
pub fn apache_names(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        let rest = l
            .strip_prefix("ServerName")
            .or_else(|| l.strip_prefix("ServerAlias"));
        if let Some(rest) = rest {
            for t in rest.split_whitespace() {
                if !t.contains('*') {
                    add(&mut out, t.split(':').next().unwrap_or(""));
                }
            }
        }
    }
    out
}

fn read_small(p: &Path) -> String {
    std::fs::File::open(p)
        .ok()
        .and_then(|f| {
            use std::io::Read;
            let mut s = String::new();
            f.take(MAX_CONF).read_to_string(&mut s).ok().map(|_| s)
        })
        .unwrap_or_default()
}

fn files_in(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|d| d.filter_map(Result::ok).map(|e| e.path()).collect())
        .unwrap_or_default();
    v.sort();
    v
}

/// The sites configured under `root` (`/` on a real server), sorted.
#[must_use]
pub fn sites_in(root: &Path) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut take = |names: Vec<String>| {
        for n in names {
            if !out.contains(&n) {
                out.push(n);
            }
        }
    };
    take(caddy_names(&read_small(&root.join("etc/caddy/Caddyfile"))));
    for f in files_in(&root.join("etc/caddy/conf.d")) {
        take(caddy_names(&read_small(&f)));
    }
    for d in ["etc/nginx/sites-enabled", "etc/nginx/conf.d"] {
        for f in files_in(&root.join(d)) {
            take(nginx_names(&read_small(&f)));
        }
    }
    for f in files_in(&root.join("etc/apache2/sites-enabled")) {
        take(apache_names(&read_small(&f)));
    }
    out.sort();
    out
}

/// The sites configured on this server.
#[must_use]
pub fn sites() -> Vec<String> {
    sites_in(Path::new("/"))
}

// ---------- reading answers ----------

/// What one request returned.
#[derive(Debug, Default, Clone)]
pub struct Resp {
    /// Process exit code of curl (0 is fine, 60 means the certificate is not trusted).
    pub exit: i32,
    /// HTTP status, 0 if none.
    pub status: u16,
    /// Header names in lower case with their values.
    pub headers: Vec<(String, String)>,
    /// The start of the page.
    pub body: String,
    /// Seconds until the first byte.
    pub ttfb: f64,
}

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Splits curl's `-i` output plus the trailing timing marker.
#[must_use]
pub fn parse_response(raw: &str) -> Resp {
    let (main, timing) = raw.rsplit_once(MARK).unwrap_or((raw, ""));
    let ttfb = timing
        .split_whitespace()
        .next()
        .and_then(|t| t.parse().ok())
        .unwrap_or(0.0);
    // Skip interim "100 Continue" blocks: the last header block before the body counts.
    let mut rest = main;
    let mut head = "";
    while rest.starts_with("HTTP/") {
        let end = rest
            .find("\r\n\r\n")
            .map(|i| (i, 4))
            .or_else(|| rest.find("\n\n").map(|i| (i, 2)));
        let Some((i, n)) = end else {
            head = rest;
            rest = "";
            break;
        };
        head = &rest[..i];
        rest = &rest[i + n..];
        if !head.lines().next().is_some_and(|l| l.contains(" 100")) {
            break;
        }
    }
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    Resp {
        exit: 0,
        status,
        headers,
        body: rest.chars().take(200_000).collect(),
        ttfb,
    }
}

fn fetch(name: &str, https: bool, path: &str, insecure: bool) -> Resp {
    let url = format!("{}://{name}{path}", if https { "https" } else { "http" });
    let mut c = Command::new("curl");
    c.args([
        "-sS",
        "-i",
        "--max-time",
        "15",
        "--max-filesize",
        "1000000",
        "--proto",
        "=http,https",
        "--noproxy",
        "*",
        "-A",
        "OwnInternet-Guard-sitecheck",
        "--resolve",
    ])
    .arg(format!("{name}:443:127.0.0.1"))
    .arg("--resolve")
    .arg(format!("{name}:80:127.0.0.1"))
    .args(["-w", &format!("\n{MARK}%{{time_starttransfer}}")]);
    if insecure {
        c.arg("-k");
    }
    c.arg(&url);
    let out = c
        .env_clear()
        .env("PATH", SAFE_PATH)
        .stdin(Stdio::null())
        .output();
    match out {
        Ok(o) => {
            let mut r = parse_response(&String::from_utf8_lossy(&o.stdout));
            r.exit = o.status.code().unwrap_or(-1);
            r
        }
        Err(_) => Resp {
            exit: 127,
            ..Resp::default()
        },
    }
}

// ---------- the checks ----------

/// Security headers on a page.
#[must_use]
pub fn header_items(r: &Resp, https: bool) -> Vec<Item> {
    let mut v = Vec::new();
    let mut want = |present: bool, label: &str, ok: &str, bad: &str, why: &str| {
        v.push(if present {
            item(label, "ok", ok, "")
        } else {
            item(label, "problem", bad, why)
        });
    };
    if https {
        want(
            r.header("strict-transport-security").is_some(),
            "Optional",
            "HSTS is set",
            "HSTS is missing",
            "Without it a browser can still be tricked into the plain http version of the site. Add the Strict-Transport-Security header once https works everywhere.",
        );
    }
    want(
        r.header("content-security-policy").is_some(),
        "Advanced",
        "A content security policy is set",
        "No content security policy",
        "A Content-Security-Policy header limits which scripts a page may run, which blunts injected scripts. It needs care to set up, so it is Advanced.",
    );
    want(
        r.header("x-content-type-options")
            .is_some_and(|v| v.eq_ignore_ascii_case("nosniff")),
        "Optional",
        "Browsers are told not to guess file types",
        "X-Content-Type-Options: nosniff is missing",
        "Without it a browser may treat an uploaded file as a script. It is safe to add on almost every site.",
    );
    let framed = r.header("x-frame-options").is_some()
        || r.header("content-security-policy")
            .is_some_and(|v| v.contains("frame-ancestors"));
    want(
        framed,
        "Optional",
        "Other sites cannot put this one in a frame",
        "Other sites can put this site in a frame",
        "That lets someone trick visitors into clicking buttons they cannot see. Add X-Frame-Options: SAMEORIGIN or a frame-ancestors rule.",
    );
    want(
        r.header("referrer-policy").is_some(),
        "Advanced",
        "A referrer policy is set",
        "No referrer policy",
        "Without one, the full address of each page is passed to the sites you link to.",
    );
    want(
        r.header("permissions-policy").is_some(),
        "Advanced",
        "A permissions policy is set",
        "No permissions policy",
        "It switches off browser features (camera, location and so on) the site does not use.",
    );
    v
}

/// Cookies set on the front page: names and flags only, never values.
#[must_use]
pub fn cookie_items(r: &Resp, https: bool) -> Vec<Item> {
    let cookies: Vec<&str> = r
        .headers
        .iter()
        .filter(|(k, _)| k == "set-cookie")
        .map(|(_, v)| v.as_str())
        .collect();
    if cookies.is_empty() {
        return vec![item(
            "Optional",
            "info",
            "The front page sets no cookies",
            "",
        )];
    }
    let mut bad = Vec::new();
    for c in &cookies {
        let mut parts = c.split(';');
        let name = parts
            .next()
            .and_then(|p| p.split('=').next())
            .unwrap_or("")
            .trim()
            .to_owned();
        let flags: Vec<String> = parts.map(|p| p.trim().to_ascii_lowercase()).collect();
        let mut missing = Vec::new();
        if https && !flags.iter().any(|f| f == "secure") {
            missing.push("Secure");
        }
        if !flags.iter().any(|f| f == "httponly") {
            missing.push("HttpOnly");
        }
        if !flags.iter().any(|f| f.starts_with("samesite")) {
            missing.push("SameSite");
        }
        if !missing.is_empty() {
            bad.push(format!("{name} (missing {})", missing.join(", ")));
        }
    }
    if bad.is_empty() {
        vec![item(
            "Optional",
            "ok",
            &format!("{} cookie(s) set with the safe flags", cookies.len()),
            "",
        )]
    } else {
        bad.truncate(6);
        vec![item(
            "Optional",
            "problem",
            "Some cookies lack safety flags",
            &format!(
                "{}. Secure keeps a cookie off plain http, HttpOnly hides it from page scripts and SameSite limits cross-site use. Ask whoever runs the app to set them on login cookies.",
                bad.join("; ")
            ),
        )]
    }
}

/// What the web server and app give away.
#[must_use]
pub fn tech_items(r: &Resp) -> Vec<Item> {
    let mut v = Vec::new();
    let mut seen = Vec::new();
    if let Some(s) = r.header("server") {
        seen.push(format!("server: {s}"));
        if s.chars().any(|c| c.is_ascii_digit()) {
            v.push(item(
                "Optional",
                "problem",
                "The web server shows its version",
                &format!("It says \"{s}\". Attackers search for known bugs by version number. Turn the version off (server_tokens off in nginx, ServerTokens Prod in Apache)."),
            ));
        }
    }
    if let Some(p) = r.header("x-powered-by") {
        seen.push(format!("powered by: {p}"));
        v.push(item(
            "Optional",
            "problem",
            "The app names the software it runs on",
            &format!("X-Powered-By says \"{p}\". It helps no visitor and helps attackers. Turn it off in the app or web server."),
        ));
    }
    let lower = r.body.to_ascii_lowercase();
    if let Some(g) = lower.find("name=\"generator\"") {
        let tail = &lower[g..];
        if let Some(c) = tail.find("content=\"") {
            let val: String = tail[c + 9..]
                .chars()
                .take_while(|&ch| ch != '"')
                .take(60)
                .collect();
            seen.push(format!("built with: {val}"));
        }
    }
    v.push(item(
        "Advanced",
        "info",
        if seen.is_empty() {
            "The site does not say what it runs on"
        } else {
            "What the site says about itself"
        },
        &seen.join("; "),
    ));
    v
}

/// Insecure addresses on an https page.
#[must_use]
pub fn mixed_content(body: &str) -> Option<usize> {
    let lower = body.to_ascii_lowercase();
    let n: usize = [
        "src=\"http://",
        "src='http://",
        "action=\"http://",
        "action='http://",
    ]
    .iter()
    .map(|p| lower.matches(p).count())
    .sum();
    (n > 0).then_some(n)
}

/// Ports that anyone on the network can try, from `ss -ltn` output.
#[must_use]
pub fn open_ports(ss: &str) -> Vec<u16> {
    let mut v: Vec<u16> = ss
        .lines()
        .filter_map(|l| l.split_whitespace().nth(3))
        .filter(|a| !a.starts_with("127.") && !a.starts_with("[::1]") && !a.starts_with("::1"))
        .filter_map(|a| a.rsplit(':').next()?.parse().ok())
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

fn run(prog: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(prog)
        .args(args)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    o.status
        .success()
        .then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

fn x509(chain: &str, extra: &[&str]) -> Option<(bool, String)> {
    use std::io::Write;
    let mut ch = Command::new("openssl")
        .args(["x509", "-noout"])
        .args(extra)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    ch.stdin.take()?.write_all(chain.as_bytes()).ok()?;
    let o = ch.wait_with_output().ok()?;
    Some((
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
    ))
}

fn certificate_items(name: &str, trusted_exit: i32) -> Vec<Item> {
    let mut v = Vec::new();
    if matches!(trusted_exit, 60 | 51 | 35) {
        v.push(item(
            "Must",
            "problem",
            "Browsers will not trust this certificate",
            "The certificate does not match the name or is not signed by an authority browsers know. Visitors see a warning page. If it is a new Let's Encrypt or Caddy certificate, check that the name points at this server.",
        ));
    }
    let chain = Command::new("openssl")
        .args(["s_client", "-connect", "127.0.0.1:443", "-servername", name])
        .env_clear()
        .env("PATH", SAFE_PATH)
        .stdin(Stdio::null())
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .filter(|t| t.contains("BEGIN CERTIFICATE"));
    let Some(chain) = chain else {
        v.push(item(
            "Must",
            "unknown",
            "Certificate not read",
            "Nothing answered on port 443 for this name, or openssl is not installed.",
        ));
        return v;
    };
    let proto = chain
        .lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix("Protocol  :")
                .map(|p| p.trim().to_owned())
        })
        .or_else(|| {
            chain
                .lines()
                .find_map(|l| l.contains("TLSv1").then(|| l.trim().to_owned()))
        })
        .unwrap_or_default();
    let proto = proto
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '.'))
        .find(|t| t.starts_with("TLSv") || t.starts_with("SSLv"))
        .unwrap_or("")
        .to_owned();
    let info = x509(&chain, &["-enddate", "-issuer"])
        .map(|(_, t)| t)
        .unwrap_or_default();
    let end = info
        .lines()
        .find_map(|l| l.strip_prefix("notAfter="))
        .unwrap_or("unknown")
        .to_owned();
    let issuer = info
        .lines()
        .find_map(|l| l.strip_prefix("issuer="))
        .unwrap_or("unknown")
        .to_owned();
    let expired = x509(&chain, &["-checkend", "0"]).is_some_and(|(ok, _)| !ok);
    let soon = x509(&chain, &["-checkend", SEC14]).is_some_and(|(ok, _)| !ok);
    v.push(if expired {
        item(
            "Must",
            "problem",
            "The certificate has expired",
            &format!("It ended on {end}. Visitors see a full-page warning. Renew it now."),
        )
    } else if soon {
        item(
            "Must",
            "problem",
            "The certificate runs out within 14 days",
            &format!("It ends on {end}. Automatic renewal should have replaced it by now: check that it still works."),
        )
    } else {
        item(
            "Must",
            "ok",
            "The certificate is valid",
            &format!("It ends on {end}. Issued by {issuer}."),
        )
    });
    if proto.contains("TLSv1.0") || proto.contains("TLSv1.1") || proto.contains("SSLv") {
        v.push(item(
            "Must",
            "problem",
            "An old encryption version is in use",
            &format!("The connection used {proto}. Allow only TLS 1.2 and 1.3."),
        ));
    } else if !proto.is_empty() {
        v.push(item(
            "Optional",
            "ok",
            "Modern encryption is used",
            &format!("The connection used {proto}."),
        ));
    }
    v
}

fn redirect_items(name: &str) -> Vec<Item> {
    let r = fetch(name, false, "/", false);
    if r.exit == 7 || r.status == 0 {
        return vec![item(
            "Optional",
            "info",
            "Port 80 does not answer",
            "Nothing listens for plain http on this name. That is fine if you never want http.",
        )];
    }
    let to_https = (300..400).contains(&r.status)
        && r.header("location")
            .is_some_and(|l| l.starts_with("https://"));
    vec![if to_https {
        item("Optional", "ok", "Plain http is sent to https", "")
    } else {
        item(
            "Optional",
            "problem",
            "Plain http works without sending visitors to https",
            "Anyone who types the name without https gets the unprotected site. Redirect http to https.",
        )
    }]
}

/// Checks one site. The name must be one of this server's sites.
pub fn check(name: &str) -> Result<Report, String> {
    check_among(name, &sites())
}

fn check_among(name: &str, known: &[String]) -> Result<Report, String> {
    let name = name.trim().to_ascii_lowercase();
    if !known.contains(&name) {
        return Err(format!(
            "Guard only checks websites hosted on this server. \"{}\" is not in this server's web configuration (Caddy, nginx or Apache).",
            sanitize::clean(&name)
        ));
    }
    let mut items = Vec::new();
    let mut page = fetch(&name, true, "/", false);
    let tls_exit = page.exit;
    let mut https = page.status != 0 || !matches!(page.exit, 7 | 28);
    if matches!(page.exit, 60 | 51 | 35) {
        page = fetch(&name, true, "/", true);
    }
    if page.status == 0 {
        https = false;
        page = fetch(&name, false, "/", false);
    }
    if page.status == 0 {
        items.push(item(
            "Must",
            "unknown",
            "The site did not answer",
            "Neither https nor http on this server gave a page for this name. Is the web server running?",
        ));
    } else {
        if https {
            items.extend(certificate_items(&name, tls_exit));
        } else {
            items.push(item(
                "Must",
                "problem",
                "The site has no https",
                "Only plain http answered. Everything visitors send, passwords included, can be read on the way.",
            ));
        }
        items.extend(redirect_items(&name));
        items.extend(header_items(&page, https));
        items.extend(cookie_items(&page, https));
        items.extend(tech_items(&page));
        if https && let Some(n) = mixed_content(&page.body) {
            items.push(item(
                "Optional",
                "problem",
                "The https page loads parts over plain http",
                &format!("{n} picture, script or form address(es) start with http://. Browsers block or warn about them. Change them to https://."),
            ));
        } else if https {
            items.push(item(
                "Optional",
                "ok",
                "No parts of the front page load over plain http",
                "",
            ));
        }
        let ms = (page.ttfb * 1000.0).round();
        items.push(if page.ttfb > 2.0 {
            item(
                "Optional",
                "problem",
                "The first byte took a long time",
                &format!("{ms} ms. Slow pages lose visitors; look at the app or the database."),
            )
        } else {
            item(
                "Optional",
                "ok",
                &format!("The page starts after {ms} ms"),
                "",
            )
        });
        for path in ["/robots.txt", "/sitemap.xml"] {
            let r = fetch(
                &name,
                https,
                path,
                https && matches!(tls_exit, 60 | 51 | 35),
            );
            items.push(item(
                "Advanced",
                "info",
                &format!(
                    "{}: {}",
                    &path[1..],
                    if r.status == 200 {
                        "present"
                    } else {
                        "not found"
                    }
                ),
                if path == "/robots.txt" && r.status == 200 {
                    "Anything listed there is public. Do not list secret folders."
                } else {
                    ""
                },
            ));
        }
    }
    // Where the name points, as this server's resolver sees it. Asks a DNS server, so not in offline mode.
    if crate::offline::refusal("look up DNS").is_some() {
        items.push(item(
            "Advanced",
            "unknown",
            "DNS not checked",
            "Offline mode is on, so Guard did not ask a DNS server.",
        ));
    } else {
        let ans = run("getent", &["ahostsv4", &name]).unwrap_or_default();
        let mut ips: Vec<&str> = ans
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .collect();
        ips.sort_unstable();
        ips.dedup();
        let mine = run("hostname", &["-I"]).unwrap_or_default();
        let mine: Vec<&str> = mine.split_whitespace().collect();
        items.push(if ips.is_empty() {
            item(
                "Advanced",
                "problem",
                "The name does not point anywhere yet",
                "Its DNS record is missing, so visitors cannot reach this site by name.",
            )
        } else if ips.iter().any(|i| mine.contains(i)) {
            item(
                "Advanced",
                "ok",
                "The name points at this server",
                &ips.join(", "),
            )
        } else {
            item(
                "Advanced",
                "info",
                "The name points at another address",
                &format!("{}. That is normal behind a proxy or a content network; otherwise visitors reach a different machine.", ips.join(", ")),
            )
        });
    }
    // Ports anyone on the network can try.
    if let Some(ss) = run("ss", &["-H", "-ltn"]) {
        let ports = open_ports(&ss);
        let risky: Vec<String> = ports
            .iter()
            .filter(|p| [3306, 5432, 6379, 27017, 9200, 11211, 5984].contains(*p))
            .map(ToString::to_string)
            .collect();
        let all = ports
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        items.push(if risky.is_empty() {
            item(
                "Must",
                "ok",
                "No database port is open to the network",
                &format!("Open to the network: {all}."),
            )
        } else {
            item(
                "Must",
                "problem",
                "A database port is open to the network",
                &format!("Port(s) {} accept connections from other machines. Databases should listen on 127.0.0.1 only.", risky.join(", ")),
            )
        });
    }
    Ok(Report { site: name, items })
}

/// `guard sitecheck ...`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["list"] => {
            for s in sites() {
                println!("{s}");
            }
            Ok(0)
        }
        ["run", name] => match check(name) {
            Ok(r) => {
                println!("{}", serde_json::to_string(&r)?);
                Ok(0)
            }
            Err(e) => {
                println!("{e}");
                Ok(1)
            }
        },
        _ => anyhow::bail!("usage: guard sitecheck list | run <site>"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_come_from_the_web_config_and_wildcards_and_junk_are_dropped() {
        let caddy = "{\n  email a@b.c\n}\napp.example.com, www.example.com {\n  reverse_proxy 127.0.0.1:3000\n}\n:8080 {\n}\n*.wild.example.com {\n}\nhttps://shop.example.org:8443 {\n  respond \"x.evil.com\"\n}\n";
        assert_eq!(
            caddy_names(caddy),
            ["app.example.com", "www.example.com", "shop.example.org"]
        );
        let nginx =
            "server {\n  server_name a.example.com *.b.example.com ~^re$ _ 10.0.0.1 localhost;\n}";
        assert_eq!(nginx_names(nginx), ["a.example.com"]);
        assert_eq!(
            nginx_names("server { listen 80; server_name one.example.com; return 301 x; }"),
            ["one.example.com"]
        );
        let apache = "<VirtualHost *:80>\nServerName c.example.com:80\nServerAlias d.example.com *.e.example.com\n</VirtualHost>";
        assert_eq!(apache_names(apache), ["c.example.com", "d.example.com"]);
    }

    #[test]
    fn sites_are_read_from_each_servers_folders() {
        let d = std::env::temp_dir().join(format!("guard-sc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for p in [
            "etc/caddy/conf.d",
            "etc/nginx/sites-enabled",
            "etc/apache2/sites-enabled",
        ] {
            std::fs::create_dir_all(d.join(p)).unwrap();
        }
        std::fs::write(
            d.join("etc/caddy/conf.d/a.example.com"),
            "a.example.com {\n}\n",
        )
        .unwrap();
        std::fs::write(
            d.join("etc/nginx/sites-enabled/x"),
            "server_name b.example.com;",
        )
        .unwrap();
        std::fs::write(
            d.join("etc/apache2/sites-enabled/y.conf"),
            "ServerName c.example.com",
        )
        .unwrap();
        assert_eq!(
            sites_in(&d),
            ["a.example.com", "b.example.com", "c.example.com"]
        );
        assert!(sites_in(&d.join("nothing")).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn any_name_that_is_not_hosted_here_is_refused_before_any_request() {
        let known = vec!["mine.example.com".to_owned()];
        for bad in [
            "google.com",
            "10.0.0.5",
            "127.0.0.1",
            "mine.example.com.evil.com",
            "localhost",
            "169.254.169.254",
            "",
        ] {
            let e = check_among(bad, &known).unwrap_err();
            assert!(
                e.contains("only checks websites hosted on this server"),
                "{bad}: {e}"
            );
        }
        let e = check_among("x\u{1b}[31m.example.com", &known).unwrap_err();
        assert!(!e.contains('\u{1b}'));
    }

    #[test]
    fn responses_are_split_into_status_headers_body_and_timing() {
        let raw = "HTTP/1.1 100 Continue\r\n\r\nHTTP/2 200\r\nServer: nginx/1.24.0\r\nSet-Cookie: sid=SECRET; Path=/\r\nStrict-Transport-Security: max-age=1\r\n\r\n<html src=\"http://x/a.js\">\n@@GUARD@@0.123";
        let r = parse_response(raw);
        assert_eq!(r.status, 200);
        assert_eq!(r.header("server"), Some("nginx/1.24.0"));
        assert!((r.ttfb - 0.123).abs() < 1e-9);
        assert_eq!(mixed_content(&r.body), Some(1));
        let h = header_items(&r, true);
        assert!(h.iter().any(|i| i.title == "HSTS is set"));
        assert!(
            h.iter()
                .any(|i| i.title.contains("content security policy") && i.state == "problem")
        );
        let c = cookie_items(&r, true);
        let all = format!("{c:?}");
        assert!(
            all.contains("sid (missing Secure, HttpOnly, SameSite)"),
            "{all}"
        );
        assert!(
            !all.contains("SECRET"),
            "a cookie value must never be shown"
        );
        assert!(
            tech_items(&r)
                .iter()
                .any(|i| i.title.contains("shows its version"))
        );
    }

    #[test]
    fn only_ports_open_to_the_network_are_listed() {
        let ss = "LISTEN 0 4096 127.0.0.1:3000 0.0.0.0:*\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 511 *:443 *:*\nLISTEN 0 4096 [::1]:6379 [::]:*\nLISTEN 0 4096 [::]:80 [::]:*\n";
        assert_eq!(open_ports(ss), [22, 80, 443]);
    }
}

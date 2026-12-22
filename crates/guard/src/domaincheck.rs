//! Domain checker: email protection (SPF, DKIM, DMARC), DNSSEC, CAA, dangling subdomains and certificate expiry.
//!
//! This is the one feature that sends the name of a domain off the server, so it is opt-in and clearly labelled:
//! the DNS lookups go to Cloudflare's public DNS-over-HTTPS service (`cloudflare-dns.com`), and the certificate
//! check connects to the domain on port 443 itself. It is refused in offline mode. Only the domain you type
//! (and its well-known subdomain names) is looked up. Guard changes nothing.

use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::sanitize;

const DIR: &str = "/var/lib/guard/domain";
const DOH: &str = "https://cloudflare-dns.com/dns-query";
const COMMON_SELECTORS: &[&str] = &[
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "k2",
    "s1",
    "s2",
    "mail",
    "dkim",
];
const SUBS: &[&str] = &[
    "www", "mail", "app", "api", "blog", "dev", "staging", "test", "shop", "docs", "status", "cdn",
    "admin", "portal",
];
/// Services where an unclaimed name can be taken over by someone else.
const TAKEOVER: &[&str] = &[
    "herokuapp.com",
    "github.io",
    "s3.amazonaws.com",
    "amazonaws.com",
    "azurewebsites.net",
    "cloudapp.net",
    "trafficmanager.net",
    "blob.core.windows.net",
    "netlify.app",
    "vercel.app",
    "fastly.net",
    "ghost.io",
    "surge.sh",
    "pantheonsite.io",
    "readme.io",
    "zendesk.com",
    "bitbucket.io",
    "wordpress.com",
];

/// One result line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub id: String,
    pub title: String,
    /// `pass`, `warn`, `fail` or `info`.
    pub status: String,
    pub detail: String,
    /// What was found, shown as is (untrusted text from DNS, cleaned).
    pub evidence: Vec<String>,
}

/// The whole result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub domain: String,
    pub time: u64,
    pub checks: Vec<Check>,
    pub notes: Vec<String>,
}

/// A plain domain name: letters, digits, hyphens and dots, at least two labels.
#[must_use]
pub fn valid_domain(d: &str) -> bool {
    let d = d.trim_end_matches('.');
    d.len() <= 253
        && d.split('.').count() >= 2
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// A DKIM selector: letters, digits, hyphen, underscore and dots.
#[must_use]
pub fn valid_selector(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with(['-', '.'])
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

fn chk(id: &str, title: &str, status: &str, detail: &str, evidence: Vec<String>) -> Check {
    Check {
        id: id.into(),
        title: title.into(),
        status: status.into(),
        detail: detail.into(),
        evidence: evidence.into_iter().map(|e| sanitize::clean(&e)).collect(),
    }
}

/// TXT strings of a DoH answer, with the quote marks and splits removed.
#[must_use]
pub fn answers(json: &Value, rtype: u32) -> Vec<String> {
    json.get("Answer")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter(|a| a.get("type").and_then(Value::as_u64) == Some(u64::from(rtype)))
        .filter_map(|a| a.get("data").and_then(Value::as_str))
        .map(|d| {
            if rtype == 16 {
                d.split("\" \"")
                    .collect::<String>()
                    .trim_matches('"')
                    .to_owned()
            } else {
                d.to_owned()
            }
        })
        .collect()
}

/// SPF: one record, a strict ending and no more than 10 lookups.
#[must_use]
pub fn spf(txt: &[String]) -> Check {
    let recs: Vec<&String> = txt
        .iter()
        .filter(|t| t.to_ascii_lowercase().starts_with("v=spf1"))
        .collect();
    let ev: Vec<String> = recs.iter().map(|s| (*s).clone()).collect();
    match recs.as_slice() {
        [] => chk(
            "spf",
            "SPF",
            "fail",
            "No SPF record. Anyone can send mail that pretends to be from this domain and receivers have no list of your real senders.",
            ev,
        ),
        [one] => {
            let low = one.to_ascii_lowercase();
            let lookups = low
                .split_whitespace()
                .filter(|t| {
                    let t = t.trim_start_matches(['+', '-', '~', '?']);
                    t.starts_with("include:")
                        || t.starts_with("a:")
                        || t == "a"
                        || t == "mx"
                        || t.starts_with("mx:")
                        || t.starts_with("exists:")
                        || t.starts_with("redirect=")
                        || t == "ptr"
                        || t.starts_with("ptr:")
                })
                .count();
            let all = low.split_whitespace().last().unwrap_or("");
            if all == "+all" || all == "all" {
                chk(
                    "spf",
                    "SPF",
                    "fail",
                    "The record ends in +all, which lets every server send as this domain.",
                    ev,
                )
            } else if lookups > 10 {
                chk(
                    "spf",
                    "SPF",
                    "fail",
                    &format!(
                        "The record needs {lookups} lookups; the limit is 10, so receivers may ignore it."
                    ),
                    ev,
                )
            } else if all == "-all" {
                chk(
                    "spf",
                    "SPF",
                    "pass",
                    "One SPF record that rejects every other sender (-all).",
                    ev,
                )
            } else if all == "~all" {
                chk(
                    "spf",
                    "SPF",
                    "warn",
                    "The record ends in ~all (soft fail): other senders are only marked. Move to -all once the list of senders is right.",
                    ev,
                )
            } else {
                chk(
                    "spf",
                    "SPF",
                    "warn",
                    "The record does not end in -all or ~all, so it does not say what to do with other senders.",
                    ev,
                )
            }
        }
        _ => chk(
            "spf",
            "SPF",
            "fail",
            "More than one SPF record. Receivers treat that as an error and ignore all of them. Merge them into one.",
            ev,
        ),
    }
}

/// DMARC: present and enforcing.
#[must_use]
pub fn dmarc(txt: &[String]) -> Check {
    let recs: Vec<&String> = txt
        .iter()
        .filter(|t| t.to_ascii_uppercase().starts_with("V=DMARC1"))
        .collect();
    let ev: Vec<String> = recs.iter().map(|s| (*s).clone()).collect();
    let Some(r) = recs.first() else {
        return chk(
            "dmarc",
            "DMARC",
            "fail",
            "No DMARC record. Receivers get no instruction about mail that fails SPF and DKIM, and you get no reports.",
            ev,
        );
    };
    let tag = |k: &str| {
        r.split(';')
            .filter_map(|p| p.trim().split_once('='))
            .find(|(n, _)| n.trim().eq_ignore_ascii_case(k))
            .map(|(_, v)| v.trim().to_ascii_lowercase())
    };
    let p = tag("p").unwrap_or_default();
    match p.as_str() {
        "reject" | "quarantine" => {
            if tag("rua").is_none() {
                chk(
                    "dmarc",
                    "DMARC",
                    "warn",
                    &format!(
                        "Policy is {p}, but there is no rua address, so you never see who sends as you."
                    ),
                    ev,
                )
            } else {
                chk(
                    "dmarc",
                    "DMARC",
                    "pass",
                    &format!("Policy is {p} and reports are requested."),
                    ev,
                )
            }
        }
        "none" => chk(
            "dmarc",
            "DMARC",
            "warn",
            "Policy is none: failures are only reported, not stopped. Move to quarantine or reject when the reports look clean.",
            ev,
        ),
        _ => chk(
            "dmarc",
            "DMARC",
            "fail",
            "The DMARC record has no valid p= policy.",
            ev,
        ),
    }
}

/// DKIM over the selectors that were tried: `(selector, record text)` for each one that exists.
#[must_use]
pub fn dkim(found: &[(String, String)], tried: usize) -> Check {
    let ev: Vec<String> = found
        .iter()
        .map(|(s, t)| format!("{s}: {}", t.chars().take(80).collect::<String>()))
        .collect();
    if found.is_empty() {
        chk(
            "dkim",
            "DKIM",
            "warn",
            &format!(
                "No DKIM key was found at the {tried} selector name(s) tried. Your provider may use another name: type it in the selector box and check again."
            ),
            ev,
        )
    } else if found
        .iter()
        .any(|(_, t)| t.replace(' ', "").contains("p=;") || t.replace(' ', "").ends_with("p="))
    {
        chk(
            "dkim",
            "DKIM",
            "fail",
            "A selector exists but its key is empty, which means it was revoked.",
            ev,
        )
    } else {
        chk(
            "dkim",
            "DKIM",
            "pass",
            &format!("{} DKIM key(s) published.", found.len()),
            ev,
        )
    }
}

/// CAA: which certificate authorities may issue.
#[must_use]
pub fn caa(records: &[String]) -> Check {
    if records.is_empty() {
        chk(
            "caa",
            "CAA",
            "warn",
            "No CAA record, so any certificate authority may issue a certificate for this domain. A CAA record limits that to the ones you use.",
            vec![],
        )
    } else {
        chk(
            "caa",
            "CAA",
            "pass",
            "CAA limits which certificate authorities may issue.",
            records.to_vec(),
        )
    }
}

/// DNSSEC: the resolver validated the answer (AD flag) and a DS record exists.
#[must_use]
pub fn dnssec(ad: bool, ds: &[String]) -> Check {
    match (ad, ds.is_empty()) {
        (true, false) => chk(
            "dnssec",
            "DNSSEC",
            "pass",
            "The domain is signed and the answer validated.",
            ds.to_vec(),
        ),
        (_, true) => chk(
            "dnssec",
            "DNSSEC",
            "warn",
            "The domain is not signed (no DS record at the parent). Signed domains are harder to spoof in transit.",
            vec![],
        ),
        (false, false) => chk(
            "dnssec",
            "DNSSEC",
            "fail",
            "A DS record exists but the answer did not validate. Resolvers that check DNSSEC may refuse this domain.",
            ds.to_vec(),
        ),
    }
}

/// Days left from an `openssl` `notAfter=Jan  1 00:00:00 2027 GMT` line, given today as days since 1970.
#[must_use]
pub fn days_left(not_after: &str, today_days: i64) -> Option<i64> {
    let t = not_after
        .trim()
        .strip_prefix("notAfter=")
        .unwrap_or(not_after)
        .split_whitespace()
        .collect::<Vec<_>>();
    let [mon, day, _time, year, ..] = t.as_slice() else {
        return None;
    };
    let m = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|x| x == mon)? as i64
        + 1;
    let (y, d) = (year.parse::<i64>().ok()?, day.parse::<i64>().ok()?);
    // Days from civil (Howard Hinnant).
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468 - today_days)
}

/// Certificate expiry as a check.
#[must_use]
pub fn cert(host: &str, left: Option<i64>) -> Check {
    let title = "Certificate";
    match left {
        None => chk(
            "cert",
            title,
            "info",
            &format!(
                "Could not read a certificate from {host}:443 (no web server there, or openssl is missing)."
            ),
            vec![],
        ),
        Some(d) if d < 0 => chk(
            "cert",
            title,
            "fail",
            &format!("The certificate for {host} expired {} day(s) ago.", -d),
            vec![],
        ),
        Some(d) if d < 14 => chk(
            "cert",
            title,
            "fail",
            &format!("The certificate for {host} expires in {d} day(s)."),
            vec![],
        ),
        Some(d) if d < 30 => chk(
            "cert",
            title,
            "warn",
            &format!("The certificate for {host} expires in {d} day(s)."),
            vec![],
        ),
        Some(d) => chk(
            "cert",
            title,
            "pass",
            &format!("The certificate for {host} is valid for {d} more day(s)."),
            vec![],
        ),
    }
}

/// Dangling names: `(subdomain, cname target, target resolves)`.
#[must_use]
pub fn dangling(rows: &[(String, String, bool)]) -> Check {
    let bad: Vec<String> = rows
        .iter()
        .filter(|(_, _, ok)| !ok)
        .map(|(s, t, _)| {
            let risky = TAKEOVER
                .iter()
                .any(|x| t.trim_end_matches('.').ends_with(x));
            format!(
                "{s} -> {t}{}",
                if risky {
                    " (a service where anyone can claim a name)"
                } else {
                    ""
                }
            )
        })
        .collect();
    if bad.is_empty() {
        chk(
            "dangling",
            "Dangling subdomains",
            "pass",
            &format!(
                "{} well-known subdomain(s) point somewhere that exists.",
                rows.len()
            ),
            vec![],
        )
    } else {
        chk(
            "dangling",
            "Dangling subdomains",
            "fail",
            "These names point at something that no longer exists. If it is on a service where names can be claimed, someone else can take it over. Remove the record or recreate the target.",
            bad,
        )
    }
}

fn curl_doh(name: &str, rtype: &str) -> Result<Value, String> {
    let url = format!("{DOH}?name={name}&type={rtype}&do=1");
    let out = Command::new(
        ["/usr/bin/curl", "/bin/curl"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
            .ok_or("curl is not installed. Install it with: apt install curl")?,
    )
    .args([
        "--silent",
        "--show-error",
        "--fail",
        "--max-time",
        "15",
        "--proto",
        "=https",
        "--tlsv1.2",
        "--max-redirs",
        "0",
        "-H",
        "accept: application/dns-json",
        &url,
    ])
    .env_clear()
    .env("PATH", "/usr/bin:/bin")
    .stdin(Stdio::null())
    .output()
    .map_err(|e| format!("could not run curl: {e}"))?;
    if !out.status.success() {
        return Err("the DNS service did not answer".into());
    }
    serde_json::from_slice(&out.stdout)
        .map_err(|_| "the DNS service gave an answer Guard could not read".into())
}

fn cert_days(host: &str) -> Option<i64> {
    let mut s = Command::new("/usr/bin/openssl")
        .args([
            "s_client",
            "-connect",
            &format!("{host}:443"),
            "-servername",
            host,
        ])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut out = Vec::new();
    // s_client stops when stdin ends; give it a short life.
    let start = std::time::Instant::now();
    let h = s.stdout.take()?;
    let t = std::thread::spawn(move || {
        let mut o = Vec::new();
        let _ = std::io::Read::read_to_end(&mut { h }, &mut o);
        o
    });
    while start.elapsed().as_secs() < 15 && s.try_wait().ok()?.is_none() {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = s.kill();
    let _ = s.wait();
    out.extend(t.join().ok()?);
    let mut x = Command::new("/usr/bin/openssl")
        .args(["x509", "-noout", "-enddate"])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    x.stdin.take()?.write_all(&out).ok()?;
    let o = x.wait_with_output().ok()?;
    let today = i64::try_from(now_secs() / 86_400).ok()?;
    days_left(String::from_utf8_lossy(&o.stdout).lines().next()?, today)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Runs every check for `domain`. Needs the network; refused in offline mode.
pub fn check(domain: &str, selectors: &[String]) -> Result<Report, String> {
    if let Some(m) = crate::offline::refusal("look up this domain on the internet") {
        return Err(m);
    }
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if !valid_domain(&domain) {
        return Err("That is not a plain domain name like example.com.".into());
    }
    if let Some(s) = selectors.iter().find(|s| !valid_selector(s)) {
        return Err(format!(
            "\"{}\" is not a valid DKIM selector name.",
            sanitize::clean(s)
        ));
    }
    curl_doh(&domain, "A")?; // fail early with a clear message if the DNS service is unreachable
    let sels: Vec<String> = if selectors.is_empty() {
        COMMON_SELECTORS.iter().map(|s| (*s).to_owned()).collect()
    } else {
        selectors.to_vec()
    };
    let (txt, dm, ds, caa_r, a, found, rows, days) = std::thread::scope(|sc| {
        let txt = sc.spawn(|| curl_doh(&domain, "TXT"));
        let dm = sc.spawn(|| curl_doh(&format!("_dmarc.{domain}"), "TXT"));
        let ds = sc.spawn(|| curl_doh(&domain, "DS"));
        let caa_r = sc.spawn(|| curl_doh(&domain, "CAA"));
        let a = sc.spawn(|| curl_doh(&domain, "A"));
        let found: Vec<_> = sels
            .iter()
            .map(|s| {
                let s = s.clone();
                let d = domain.clone();
                sc.spawn(move || {
                    let j = curl_doh(&format!("{s}._domainkey.{d}"), "TXT").ok()?;
                    answers(&j, 16)
                        .into_iter()
                        .find(|t| t.contains("p=") || t.to_ascii_uppercase().contains("V=DKIM1"))
                        .map(|t| (s, t))
                })
            })
            .collect();
        let rows: Vec<_> = SUBS
            .iter()
            .map(|s| {
                let host = format!("{s}.{domain}");
                sc.spawn(move || {
                    let j = curl_doh(&host, "CNAME").ok()?;
                    let target = answers(&j, 5).into_iter().next()?;
                    let t = target.trim_end_matches('.').to_owned();
                    let ok = valid_domain(&t)
                        && curl_doh(&t, "A").ok().is_some_and(|r| {
                            !answers(&r, 1).is_empty() || !answers(&r, 28).is_empty()
                        });
                    Some((host, target, ok))
                })
            })
            .collect();
        let days: Vec<_> = [domain.clone(), format!("www.{domain}")]
            .into_iter()
            .map(|h| sc.spawn(move || (h.clone(), cert_days(&h))))
            .collect();
        (
            txt.join().unwrap_or(Err("lookup failed".into())),
            dm.join().unwrap_or(Err("lookup failed".into())),
            ds.join().unwrap_or(Err("lookup failed".into())),
            caa_r.join().unwrap_or(Err("lookup failed".into())),
            a.join().unwrap_or(Err("lookup failed".into())),
            found
                .into_iter()
                .filter_map(|h| h.join().ok().flatten())
                .collect::<Vec<_>>(),
            rows.into_iter()
                .filter_map(|h| h.join().ok().flatten())
                .collect::<Vec<_>>(),
            days.into_iter()
                .filter_map(|h| h.join().ok())
                .collect::<Vec<_>>(),
        )
    });
    let mut checks = Vec::new();
    let txt_a = txt.map(|j| answers(&j, 16))?;
    checks.push(spf(&txt_a));
    checks.push(dmarc(&dm.map(|j| answers(&j, 16)).unwrap_or_default()));
    checks.push(dkim(&found, sels.len()));
    let ad = a
        .ok()
        .and_then(|j| j.get("AD").and_then(Value::as_bool))
        .unwrap_or(false);
    checks.push(dnssec(ad, &ds.map(|j| answers(&j, 43)).unwrap_or_default()));
    checks.push(caa(&caa_r.map(|j| answers(&j, 257)).unwrap_or_default()));
    checks.push(dangling(&rows));
    for (h, d) in days.into_iter() {
        if d.is_some() || h == domain {
            let mut c = cert(&h, d);
            c.id = format!("cert-{h}");
            checks.push(c);
        }
    }
    let r = Report {
        domain,
        time: now_secs(),
        checks,
        notes: vec![
            "Sent to cloudflare-dns.com: this domain name and the names of its well-known subdomains. The certificate check connected to the domain on port 443. Nothing else left this server, and nothing was changed.".into(),
        ],
    };
    save(&r);
    Ok(r)
}

fn save(r: &Report) {
    let _ = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(DIR);
    if let Ok(j) = serde_json::to_string(r) {
        let _ = std::fs::write(format!("{DIR}/last.json"), j);
    }
}

/// The last saved result.
#[must_use]
pub fn last() -> Option<Report> {
    serde_json::from_slice(&std::fs::read(format!("{DIR}/last.json")).ok()?).ok()
}

/// `guard domain check <domain> [--selectors a,b] [--json]` and `guard domain last [--json]`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    let json = args.iter().any(|a| a == "--json");
    let a: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| *a != "--json")
        .collect();
    let rep = match a.as_slice() {
        ["last"] => last(),
        ["check", d] => Some(check(d, &[]).map_err(|e| anyhow::anyhow!(e))?),
        ["check", d, "--selectors", s] => {
            let sel: Vec<String> = s
                .split(',')
                .map(|x| x.trim().to_owned())
                .filter(|x| !x.is_empty())
                .collect();
            Some(check(d, &sel).map_err(|e| anyhow::anyhow!(e))?)
        }
        _ => anyhow::bail!(
            "usage: guard domain check <domain> [--selectors a,b] [--json] | guard domain last [--json]"
        ),
    };
    if json {
        println!("{}", serde_json::to_string(&rep)?);
    } else if let Some(r) = rep {
        println!("{}", r.domain);
        for c in &r.checks {
            println!("[{}] {}: {}", c.status, c.title, c.detail);
            for e in &c.evidence {
                println!("      {e}");
            }
        }
    } else {
        println!("Not looked yet.");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn names_and_selectors_are_checked_before_anything_is_sent() {
        assert!(
            valid_domain("example.com")
                && valid_domain("a-b.example.co.uk.")
                && !valid_domain("localhost")
        );
        assert!(
            !valid_domain("exa mple.com")
                && !valid_domain("-a.com")
                && !valid_domain("a.com/../x")
                && !valid_domain("a..com")
        );
        assert!(
            valid_selector("selector1")
                && valid_selector("s_1.x")
                && !valid_selector("a b")
                && !valid_selector("-x")
                && !valid_selector("")
        );
    }

    #[test]
    fn spf_cases() {
        assert_eq!(spf(&[]).status, "fail");
        assert_eq!(
            spf(&s(&["v=spf1 include:_spf.google.com -all"])).status,
            "pass"
        );
        assert_eq!(spf(&s(&["v=spf1 mx ~all"])).status, "warn");
        assert_eq!(spf(&s(&["v=spf1 +all"])).status, "fail");
        assert_eq!(spf(&s(&["v=spf1 -all", "v=spf1 mx -all"])).status, "fail");
        let many = format!(
            "v=spf1 {} -all",
            (0..11)
                .map(|i| format!("include:a{i}.example.com"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        assert_eq!(spf(&[many]).status, "fail");
    }

    #[test]
    fn dmarc_and_dkim_cases() {
        assert_eq!(dmarc(&[]).status, "fail");
        assert_eq!(
            dmarc(&s(&["v=DMARC1; p=none; rua=mailto:a@b.c"])).status,
            "warn"
        );
        assert_eq!(dmarc(&s(&["v=DMARC1; p=reject"])).status, "warn");
        assert_eq!(
            dmarc(&s(&["v=DMARC1; p=reject; rua=mailto:a@b.c"])).status,
            "pass"
        );
        assert_eq!(dkim(&[], 10).status, "warn");
        assert_eq!(
            dkim(&[("google".into(), "v=DKIM1; k=rsa; p=ABC".into())], 10).status,
            "pass"
        );
        assert_eq!(
            dkim(&[("old".into(), "v=DKIM1; p=".into())], 10).status,
            "fail"
        );
    }

    #[test]
    fn dnssec_caa_and_dangling() {
        assert_eq!(dnssec(true, &s(&["1 13 2 abc"])).status, "pass");
        assert_eq!(dnssec(false, &[]).status, "warn");
        assert_eq!(dnssec(false, &s(&["1 13 2 abc"])).status, "fail");
        assert_eq!(caa(&[]).status, "warn");
        assert_eq!(caa(&s(&["0 issue \"letsencrypt.org\""])).status, "pass");
        let d = dangling(&[
            ("blog.x.com".into(), "old.herokuapp.com.".into(), false),
            ("www.x.com".into(), "x.com.".into(), true),
        ]);
        assert_eq!(d.status, "fail");
        assert!(
            d.evidence[0].contains("anyone can claim"),
            "{:?}",
            d.evidence
        );
        assert_eq!(dangling(&[]).status, "pass");
    }

    #[test]
    fn certificate_days_are_counted_from_the_openssl_date() {
        // 2027-01-01 is day 20_819 since 1970.
        assert_eq!(
            days_left("notAfter=Jan  1 00:00:00 2027 GMT", 20_819 - 10),
            Some(10)
        );
        assert_eq!(
            days_left("notAfter=Dec 31 12:00:00 2026 GMT", 20_819),
            Some(-1)
        );
        assert_eq!(days_left("garbage", 0), None);
        assert_eq!(cert("x.com", Some(5)).status, "fail");
        assert_eq!(cert("x.com", Some(20)).status, "warn");
        assert_eq!(cert("x.com", Some(90)).status, "pass");
        assert_eq!(cert("x.com", Some(-3)).status, "fail");
        assert_eq!(cert("x.com", None).status, "info");
    }

    #[test]
    fn doh_answers_are_filtered_by_type_and_txt_pieces_are_joined() {
        let j: Value = serde_json::from_str(r#"{"Answer":[{"type":16,"data":"\"v=spf1 \" \"-all\""},{"type":5,"data":"x.example.com."}]}"#).unwrap();
        assert_eq!(answers(&j, 16), vec!["v=spf1 -all".to_owned()]);
        assert_eq!(answers(&j, 5), vec!["x.example.com.".to_owned()]);
        assert!(answers(&j, 1).is_empty());
    }
}

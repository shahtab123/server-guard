//! HTML for every screen. All host-derived text goes through `esc`.

use super::settings::{self, Settings};
use super::sysinfo::Sys;
use crate::addons::{Block, View};
use crate::breakin::{BreakinList, ListStatus};
use crate::check::CheckReport;
use crate::finding::{GuardFinding, Status};
use crate::label::Label;
use crate::report::html_escape;
use crate::sanitize;

fn esc(s: &str) -> String {
    html_escape(s)
}

/// Things every page needs: the Fixes count and a waiting change, if any.
#[derive(Debug, Clone, Copy, Default)]
pub struct Shell {
    pub fixes: Option<u32>,
    pub pending: Option<u64>,
    pub purpose: Option<&'static str>,
    /// Reload the page every few seconds (an add-on is being installed).
    pub refresh: bool,
}

/// What the owner says the server is for. Picks which add-ons are recommended.
pub struct Purpose {
    pub key: &'static str,
    pub title: &'static str,
    pub blurb: &'static str,
    /// Add-ons recommended on top of the Must items.
    pub extra: &'static [&'static str],
}

pub const PURPOSES: &[Purpose] = &[
    Purpose {
        key: "personal",
        title: "Personal or hobby",
        blurb: "Your own projects, a VPN, a bot, tests.",
        extra: &[
            "Hardened network settings",
            "Alerts to your phone",
            "Backups with a test restore",
        ],
    },
    Purpose {
        key: "website",
        title: "A website or web app",
        blurb: "Public pages, a shop, an API, a blog.",
        extra: &[
            "Hardened network settings",
            "Alerts to your phone",
            "Encrypted backups",
            "Web shell watch",
            "Web app protection",
            "Easy HTTPS and app hosting",
            "Code watch",
            "Fake-secret decoys",
            "Secret and AI-setup scan",
        ],
    },
    Purpose {
        key: "business",
        title: "Company or client work",
        blurb: "Other people depend on it and may ask for proof.",
        extra: &[
            "Hardened network settings",
            "Alerts to your phone",
            "Backups with a test restore",
            "File change check",
            "Fake-secret decoys",
            "Secret and AI-setup scan",
            "Practice attacks (guard drill)",
        ],
    },
    Purpose {
        key: "ai",
        title: "AI tools or agents",
        blurb: "Runs AI services, MCP servers or coding agents.",
        extra: &[
            "Hardened network settings",
            "Alerts to your phone",
            "Secret and AI-setup scan",
            "Fake-secret decoys",
            "Machine-speed alarm",
            "Trap services",
            "AI-service attacker blocklist",
        ],
    },
];

fn purpose_of(key: Option<&str>) -> Option<&'static Purpose> {
    PURPOSES.iter().find(|p| Some(p.key) == key)
}

fn icon(name: &str) -> String {
    let d = match name {
        "home" => "<path d=\"M3 11l9-8 9 8\"/><path d=\"M5 10v10h14V10\"/>",
        "tool" => {
            "<path d=\"M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.6 2.6-2.4-.6-.6-2.4z\"/>"
        }
        "activity" => "<path d=\"M22 12h-4l-3 9L9 3l-3 9H2\"/>",
        "globe" => {
            "<circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"M3 12h18\"/><path d=\"M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z\"/>"
        }
        "puzzle" => "<path d=\"M10 4h4v3a2 2 0 1 0 4 0V4h2v6h-3a2 2 0 1 0 0 4h3v6H4V4z\"/>",
        "target" => {
            "<circle cx=\"12\" cy=\"12\" r=\"9\"/><circle cx=\"12\" cy=\"12\" r=\"5\"/><circle cx=\"12\" cy=\"12\" r=\"1\"/>"
        }
        "refresh" => "<path d=\"M21 12a9 9 0 1 1-3-6.7\"/><path d=\"M21 3v6h-6\"/>",
        "history" => {
            "<path d=\"M3 12a9 9 0 1 0 3-6.7\"/><path d=\"M3 3v6h6\"/><path d=\"M12 7v5l3 2\"/>"
        }
        "settings" => {
            "<path d=\"M4 6h16M4 12h16M4 18h16\"/><circle cx=\"9\" cy=\"6\" r=\"2\" fill=\"#fff\"/><circle cx=\"15\" cy=\"12\" r=\"2\" fill=\"#fff\"/><circle cx=\"8\" cy=\"18\" r=\"2\" fill=\"#fff\"/>"
        }
        "eye" => {
            "<path d=\"M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z\"/><circle cx=\"12\" cy=\"12\" r=\"3\"/>"
        }
        "alert" => "<path d=\"M8 2h8l6 6v8l-6 6H8l-6-6V8z\"/><path d=\"M12 8v5M12 16h.01\"/>",
        "shield" => {
            "<path d=\"M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z\"/><path d=\"M9 12l2 2 4-4\"/>"
        }
        _ => "",
    };
    format!(
        "<svg class=\"ic\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\">{d}</svg>"
    )
}

const NAV: &[(&str, &str, &str)] = &[
    ("/", "Overview", "home"),
    ("/fixes", "Fixes", "tool"),
    ("/monitor", "Monitor", "activity"),
    ("/addons", "Add-ons", "puzzle"),
    ("/sitecheck", "Website check", "globe"),
    ("/cves", "Known flaws", "alert"),
    ("/fim", "File watch", "eye"),
    ("/incident", "Incident", "alert"),
    ("/activity", "Activity", "eye"),
    ("/containers", "Containers", "puzzle"),
    ("/domain", "Domain check", "globe"),
    ("/compliance", "Profiles", "puzzle"),
    ("/reports", "Reports", "refresh"),
    ("/traps", "Traps", "target"),
    ("/access", "Access", "shield"),
    ("/updates", "Updates", "refresh"),
    ("/history", "History", "history"),
    ("/settings", "Settings", "settings"),
];

fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// Wraps a screen body in the sidebar layout.
#[must_use]
pub fn layout(title: &str, active: &str, body: &str, shell: &Shell) -> String {
    let mut nav = String::new();
    for (href, label, ic) in NAV {
        let cur = if *href == active {
            " class=\"on\" aria-current=\"page\""
        } else {
            ""
        };
        let badge = match (*href, shell.fixes) {
            ("/fixes", Some(n)) if n > 0 => format!("<span class=\"nb\">{n}</span>"),
            _ => String::new(),
        };
        nav.push_str(&format!(
            "<a href=\"{href}\"{cur}>{}<span>{label}</span>{badge}</a>",
            icon(ic)
        ));
    }
    let em = if active == "/emergency" { " on" } else { "" };
    let banner = shell.pending.map_or_else(String::new, pending_banner);
    let foot = if matches!(active, "/domain" | "/cves" | "/containers") {
        "Runs on this server. Only the lookup button on this page sends anything off it, and the page says what."
    } else {
        "Runs on this server only. Nothing here is sent anywhere."
    };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{} · OwnInternet Guard</title>{}<link rel=\"stylesheet\" href=\"/app.css\"></head><body>\
<a class=\"skip\" href=\"#main\">Skip to content</a>\
<input type=\"checkbox\" id=\"navtoggle\" class=\"navtoggle\" aria-label=\"Show menu\">\
<div class=\"app\"><aside class=\"side\"><div class=\"brand\">{}<span>Guard</span></div>\
<label for=\"navtoggle\" class=\"close\">Close</label><nav aria-label=\"Main\">{nav}</nav>\
<a class=\"emerg{em}\" href=\"/emergency\">{}<span>Emergency</span></a></aside>\
<div class=\"content\"><header class=\"mobilebar\"><label for=\"navtoggle\" class=\"burger\">Menu</label><strong>Guard</strong></header>\
<main id=\"main\">{banner}{body}</main>\
<footer>{foot}</footer></div></div>\
<script src=\"/app.js\" defer></script></body></html>",
        esc(title),
        if shell.refresh {
            "<meta http-equiv=\"refresh\" content=\"4\">"
        } else {
            ""
        },
        icon("shield"),
        icon("alert"),
    )
}

/// Page for visitors without a session.
#[must_use]
pub fn signed_out() -> String {
    layout(
        "Sign in",
        "",
        "<div class=\"card narrow\"><h1>Open the link from your terminal</h1>\
<p>This page needs the one-time link printed when you ran <code>sudo guard ui</code>. \
Run it again to get a new link.</p></div>",
        &Shell::default(),
    )
}

/// Simple message screen.
#[must_use]
pub fn message(title: &str, active: &str, text: &str, shell: &Shell) -> String {
    layout(
        title,
        active,
        &format!(
            "<div class=\"card narrow\"><h1>{}</h1><p>{}</p></div>",
            esc(title),
            esc(text)
        ),
        shell,
    )
}

fn csrf_field(csrf: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"csrf\" value=\"{}\">",
        esc(csrf)
    )
}

fn button_form(
    action: &str,
    csrf: &str,
    fields: &[(&str, &str)],
    label: &str,
    class: &str,
) -> String {
    let mut f = format!(
        "<form method=\"post\" action=\"{action}\">{}",
        csrf_field(csrf)
    );
    for (k, v) in fields {
        f.push_str(&format!(
            "<input type=\"hidden\" name=\"{k}\" value=\"{}\">",
            esc(v)
        ));
    }
    f.push_str(&format!(
        "<button class=\"btn {class}\" type=\"submit\">{}</button></form>",
        esc(label)
    ));
    f
}

fn open(f: &GuardFinding) -> bool {
    matches!(f.status, Status::Fail | Status::Unknown)
}

/// Shield level 0..=3 from open findings.
#[must_use]
pub fn shield_level(report: &CheckReport) -> u8 {
    let any = |label: Label| report.findings.iter().any(|f| f.label == label && open(f));
    if any(Label::Must) {
        0
    } else if any(Label::Optional) {
        1
    } else if any(Label::Advanced) {
        2
    } else {
        3
    }
}

/// (done, total) for Must findings that were scored.
#[must_use]
pub fn must_progress(report: &CheckReport) -> (usize, usize) {
    let must: Vec<&GuardFinding> = report
        .findings
        .iter()
        .filter(|f| f.label == Label::Must && f.status != Status::Skip)
        .collect();
    (
        must.iter().filter(|f| f.status == Status::Pass).count(),
        must.len(),
    )
}

fn shield_name(level: u8) -> &'static str {
    match level {
        0 => "Open: Must items need fixing",
        1 => "Locked: the Must items are done",
        2 => "Hardened: Optional items done",
        _ => "Sealed: everything done",
    }
}

fn score_meaning(v: u32) -> &'static str {
    match v {
        90..=100 => "Strong. Few things left.",
        70..=89 => "Fair. Some gaps worth closing.",
        50..=69 => "Weak. Fix the Must items first.",
        _ => "Exposed. Fix the Must items now.",
    }
}

fn pending_banner(deadline: u64) -> String {
    format!(
        "<section class=\"banner\" role=\"alert\"><strong>A change is waiting for you.</strong> \
Open a <b>new</b> SSH window and run <code>sudo guard confirm</code> to keep it. \
Otherwise Guard puts everything back in <b class=\"countdown\" data-deadline=\"{deadline}\">a few minutes</b>.</section>"
    )
}

fn tile(label: &str, value: Option<u32>, caption: &str) -> String {
    let (v, cls) = value.map_or(("–".to_owned(), "t"), |p| {
        (
            format!("{p}%"),
            if p >= 90 {
                "t hot"
            } else if p >= 75 {
                "t warm"
            } else {
                "t"
            },
        )
    });
    let bar = value.map_or(String::new(), |p| {
        format!(
            "<div class=\"mini\"><i class=\"w{}\"></i></div>",
            p.min(100)
        )
    });
    format!(
        "<div class=\"{cls}\"><span class=\"k\">{}</span><span class=\"v\">{v}</span>{bar}<span class=\"c\">{}</span></div>",
        esc(label),
        esc(caption)
    )
}

fn badge(label: Label) -> String {
    format!(
        "<span class=\"badge {}\">{}</span>",
        label.as_str().to_ascii_lowercase(),
        label.as_str()
    )
}

fn what_might_break(module: &str) -> &'static str {
    match module {
        "ssh.server" => {
            "If your SSH key is not set up you could lose access. Guard refuses when password is the only way in, and a 5 minute timer puts everything back unless you confirm from a new SSH window."
        }
        "firewall.inbound" => {
            "Ports you did not allow stop answering (your SSH port stays open). A 5 minute timer puts everything back unless you confirm from a new SSH window."
        }
        "kernel.sysctl" => {
            "Rarely anything. A few VPN or routing setups rely on settings this changes."
        }
        "updates.auto" => {
            "Security updates install by themselves and some services restart when they do."
        }
        "ssh.bruteforce" => {
            "Too many wrong passwords bans that address for a while. Your own typos can do it too."
        }
        "user.admin" => "Adds or changes an admin account. Check the plan before you apply.",
        _ => "Guard shows the exact changes first and you can undo them.",
    }
}

fn fixable(f: &GuardFinding) -> Option<&str> {
    f.fix_id
        .as_deref()
        .filter(|m| crate::profile::PERSONAL_MODULES.contains(m))
}

/// A row in a "to fix" list: title, badges, details, action.
fn fix_row(f: &GuardFinding, csrf: &str, with_details: bool) -> String {
    let action = match fixable(f) {
        Some(m) => button_form(
            "/fix/plan",
            csrf,
            &[("module", m)],
            "Review fix",
            "primary small",
        ),
        None => "<span class=\"you\">You do this</span>".to_owned(),
    };
    let state = if f.status == Status::Unknown {
        "<span class=\"badge unk\">Could not check</span>"
    } else {
        ""
    };
    let details = if with_details {
        let brk = fixable(f).map_or(String::new(), |m| {
            format!(
                "<h4>What might break</h4><p>{}</p>",
                esc(what_might_break(m))
            )
        });
        format!(
            "<details><summary>Details</summary><div class=\"more\"><p class=\"why\">{}</p>{brk}<p class=\"id\">{} · {} importance</p></div></details>",
            esc(&f.explanation),
            esc(&f.id),
            f.severity.as_str()
        )
    } else {
        String::new()
    };
    format!(
        "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\">{} {} {state}</div>{details}</div><div class=\"fact\">{action}</div></div>",
        esc(&f.title),
        badge(f.label)
    )
}

/// Overview, or the first-run steps when no check has happened yet.
#[must_use]
pub fn overview(
    report: Option<&CheckReport>,
    sys: &Sys,
    activity: &[String],
    blocked: Option<usize>,
    csrf: &str,
    shell: &Shell,
) -> String {
    let (pill, pill_cls) = match report {
        None => ("Not checked yet", "mute"),
        Some(r) if r.things_to_fix == 0 => ("Looking good", "ok"),
        Some(_) => ("Needs attention", "warn"),
    };
    let mut b = format!(
        "<div class=\"top\"><h1>{} <small>{}</small></h1><span class=\"pill {pill_cls}\">{pill}</span></div>",
        esc(&sys.host),
        esc(&sys.os)
    );
    b.push_str("<div class=\"tiles\">");
    b.push_str(&tile("CPU", sys.cpu_pct, "load against cores"));
    b.push_str(&tile("Memory", sys.mem_pct, "in use"));
    b.push_str(&tile("Disk", sys.disk_pct, "of / used"));
    b.push_str(&format!(
        "<div class=\"t\"><span class=\"k\">Up for</span><span class=\"v sm\">{}</span><span class=\"c\">{}</span></div></div>",
        esc(sys.uptime.as_deref().unwrap_or("–")),
        match blocked {
            Some(1) => "1 address blocked by CrowdSec".to_owned(),
            Some(n) => format!("{n} addresses blocked by CrowdSec"),
            None => "blocked attackers: add CrowdSec in Add-ons".to_owned(),
        }
    ));

    let Some(r) = report else {
        let Some(p) = purpose_of(shell.purpose) else {
            b.push_str(&purpose_card(csrf));
            return layout("Overview", "/", &b, shell);
        };
        b.push_str(&format!(
            "<div class=\"card\"><div class=\"chead\"><h2>Let's look at this server</h2><span class=\"sub\">For: {} · <a class=\"link\" href=\"/change-purpose\">change</a></span></div>\
<p class=\"sub\">Guard tells you in plain words what to fix. It changes nothing until you press a Fix button.</p>\
<ol class=\"steps\"><li><b>Check</b><span>The server is read, nothing is changed. About 10 seconds.</span></li>\
<li><b>Read</b><span>The Must items come first.</span></li>\
<li><b>Fix</b><span>One at a time. Each shows its exact changes and can be undone.</span></li></ol>",
            esc(p.title)
        ));
        b.push_str(&button_form(
            "/check",
            csrf,
            &[],
            "Run the first check",
            "primary",
        ));
        b.push_str("</div>");
        return layout("Overview", "/", &b, shell);
    };

    let level = shield_level(r);
    let (done, total) = must_progress(r);
    let pct = (done * 100).checked_div(total).unwrap_or(100);
    b.push_str(&format!(
        "<div class=\"card\"><div class=\"shield\"><div><span class=\"eyebrow\">Shield level {level} of 3</span><h2>{}</h2></div>\
<div class=\"score\"><b>{}</b>/100<span>{}</span></div></div>\
<div class=\"bar\" role=\"progressbar\" aria-valuenow=\"{pct}\" aria-valuemin=\"0\" aria-valuemax=\"100\"><i class=\"w{pct}\"></i></div>\
<p class=\"sub\">{done} of {total} must-dos done · {} to fix in total</p></div>",
        shield_name(level),
        r.score.value,
        esc(score_meaning(r.score.value)),
        r.things_to_fix
    ));

    let mut next: Vec<&GuardFinding> = r.findings.iter().filter(|f| open(f)).collect();
    next.sort_by_key(|f| (f.label as u8, std::cmp::Reverse(f.severity.weight())));
    b.push_str("<div class=\"card\"><div class=\"chead\"><h2>Fix next</h2>");
    if r.things_to_fix > 0 {
        b.push_str("<a class=\"link\" href=\"/fixes\">See all fixes</a>");
    }
    b.push_str("</div>");
    if next.is_empty() {
        b.push_str("<p class=\"okmsg\">Nothing to fix. Everything Guard checks passes.</p>");
    }
    for f in next.iter().take(5) {
        b.push_str(&fix_row(f, csrf, false));
    }
    b.push_str("</div>");

    b.push_str("<div class=\"card\"><div class=\"chead\"><h2>Add-ons</h2><a class=\"link\" href=\"/addons\">See all</a></div><table class=\"tbl\"><thead><tr><th>Protection</th><th>Status</th></tr></thead><tbody>");
    for (name, module) in [
        ("Safe login", "ssh.server"),
        ("Firewall", "firewall.inbound"),
        ("Block password guessing", "ssh.bruteforce"),
        ("Automatic security updates", "updates.auto"),
    ] {
        let (s, c) = module_state(Some(r), module);
        b.push_str(&format!(
            "<tr><td>{name}</td><td><span class=\"st {c}\">{s}</span></td></tr>"
        ));
    }
    b.push_str("</tbody></table></div>");

    b.push_str("<div class=\"card\"><h2>Recent activity</h2>");
    if activity.is_empty() {
        b.push_str("<p class=\"sub\">Nothing yet. Changes Guard makes will show up here.</p>");
    } else {
        b.push_str("<ul class=\"act\">");
        for line in activity {
            b.push_str(&format!("<li>{}</li>", esc(&sanitize::clean(line))));
        }
        b.push_str("</ul>");
    }
    b.push_str("</div>");
    for n in &r.notices {
        b.push_str(&format!(
            "<p class=\"note\">{}</p>",
            esc(&sanitize::clean(n))
        ));
    }
    b.push_str(&button_form(
        "/check",
        csrf,
        &[],
        "Run the check again",
        "ghost",
    ));
    layout("Overview", "/", &b, shell)
}

/// Fixes grouped Must / Optional / Advanced.
#[must_use]
pub fn fixes(report: Option<&CheckReport>, csrf: &str, shell: &Shell) -> String {
    let Some(r) = report else {
        return layout(
            "Fixes",
            "/fixes",
            "<div class=\"card narrow\"><h1>Fixes</h1><p>Run the check first, from the Overview.</p></div>",
            shell,
        );
    };
    let mut b = format!(
        "<div class=\"top\"><h1>Fixes <small>{} to fix</small></h1></div>",
        r.things_to_fix
    );
    for (label, blurb) in [
        (
            Label::Must,
            "Leaving these open puts the server at clear risk.",
        ),
        (Label::Optional, "Worth doing on most servers."),
        (Label::Advanced, "Extra protection that needs care."),
    ] {
        let items: Vec<&GuardFinding> = r
            .findings
            .iter()
            .filter(|f| f.label == label && open(f))
            .collect();
        b.push_str(&format!(
            "<div class=\"card\"><div class=\"chead\"><h2>{} <span class=\"count\">{}</span></h2><span class=\"sub\">{blurb}</span></div>",
            label.as_str(),
            items.len()
        ));
        if items.is_empty() {
            b.push_str("<p class=\"okmsg\">Nothing open here.</p>");
        }
        for f in items {
            b.push_str(&fix_row(f, csrf, true));
        }
        b.push_str("</div>");
    }
    layout("Fixes", "/fixes", &b, shell)
}

/// The exact plan, the rescue sheet and the Apply button.
#[must_use]
pub fn plan_review(module: &str, plan: &str, hash: &str, csrf: &str, shell: &Shell) -> String {
    let lockout = module == "ssh.server" || module == "firewall.inbound";
    let mut b = format!(
        "<div class=\"top\"><h1>Review the fix <small>{}</small></h1></div>\
<div class=\"card\"><h2>Exactly what will change</h2><p class=\"sub\">Nothing has happened yet.</p><pre class=\"plan\">{}</pre>\
<h4>What might break</h4><p>{}</p></div>",
        esc(module),
        esc(plan),
        esc(what_might_break(module))
    );
    if lockout {
        b.push_str(&rescue_box());
    }
    b.push_str("<div class=\"row\">");
    b.push_str(&button_form(
        "/fix/apply",
        csrf,
        &[("module", module), ("hash", hash)],
        "Apply these changes",
        "primary",
    ));
    b.push_str("<a class=\"btn ghost\" href=\"/fixes\">Cancel</a></div>");
    layout("Review", "/fixes", &b, shell)
}

fn rescue_box() -> String {
    "<div class=\"card rescue\"><h2>Rescue sheet</h2>\
<p>If you cannot log in afterwards, open your hosting provider's web console and run:</p>\
<pre>sudo guard undo --last</pre>\
<p>To keep the change, open a <b>new</b> SSH window and run:</p><pre>sudo guard confirm</pre>\
<p>You have 5 minutes. After that Guard undoes the change by itself.</p></div>"
        .to_owned()
}

/// Result of an apply or undo.
#[must_use]
pub fn apply_result(module: &str, exit: i32, output: &str, shell: &Shell) -> String {
    let (title, cls) = match exit {
        4 => ("Applied, waiting for you", "warn"),
        0 => ("Done", "ok"),
        _ => ("Not applied", "bad"),
    };
    let extra = if exit == 4 || exit == 0 {
        ""
    } else {
        "<p class=\"sub\">Guard stopped or put things back. The details are below.</p>"
    };
    let b = format!(
        "<div class=\"top\"><h1>{title}</h1><span class=\"pill {cls}\">{}</span></div>\
<div class=\"card\">{extra}<pre class=\"plan\">{}</pre><p><a class=\"btn primary\" href=\"/\">Back to overview</a></p></div>",
        esc(module),
        esc(output)
    );
    layout("Result", "/fixes", &b, shell)
}

fn list_html(name: &str, list: &BreakinList) -> String {
    let mut s = format!("<div class=\"card\"><h2>{}</h2>", esc(name));
    match list.status {
        ListStatus::CouldNotList => s.push_str(&format!(
            "<p class=\"sub\">{}</p>",
            esc(list.reason.as_deref().unwrap_or("could not list"))
        )),
        ListStatus::Ok if list.items.is_empty() => {
            s.push_str("<p class=\"okmsg\">Nothing found.</p>")
        }
        ListStatus::Ok => {
            s.push_str("<ul class=\"mono\">");
            for item in list.items.iter().take(sanitize::MAX_LISTED_ITEMS) {
                s.push_str(&format!("<li>{}</li>", esc(&item.text)));
            }
            s.push_str("</ul>");
        }
    }
    s.push_str("</div>");
    s
}

/// Monitor: break-in inventory from the last check.
#[must_use]
pub fn monitor(
    report: Option<&CheckReport>,
    blocks: Option<&[Block]>,
    web: Option<&crate::webshell::Overview>,
    speed: Option<&crate::speed::Status>,
    csrf: &str,
    shell: &Shell,
) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Monitor <small>what the last check saw</small></h1></div>\
<p class=\"sub wide\">Graphs come in a later release. \
Read these lists and judge them yourself: the text comes from the server and is not trusted.</p>",
    );
    if let Some(w) = web {
        b.push_str("<div class=\"card\"><h2>Web shell watch</h2>");
        if w.roots.is_empty() {
            b.push_str("<p class=\"sub\">No web folder found (looked in /var/www, /srv/www, /srv/http and the nginx default). Shells started by a web server are still watched.</p>");
        } else {
            let roots: Vec<String> = w
                .roots
                .iter()
                .map(|r| format!("<code>{}</code>", esc(r)))
                .collect();
            b.push_str(&format!("<p class=\"sub\">Watching {} for new or changed scripts, and every look checks whether a web server started a shell. The watcher must be running (see Settings). Some programs run shell commands on purpose, so read each line before acting.</p>", roots.join(", ")));
        }
        if w.findings.is_empty() {
            b.push_str("<p class=\"sub\">Nothing found so far.</p>");
        }
        for f in w.findings.iter().take(20) {
            let act = if f.kind == "file" && f.target.starts_with('/') {
                button_form(
                    "/webshell/quarantine",
                    csrf,
                    &[("path", &f.target)],
                    "Quarantine",
                    "ghost small",
                )
            } else {
                String::new()
            };
            b.push_str(&format!(
                "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\"><span class=\"pill {}\">{}</span> <code>{}</code></div><p class=\"sub\">{}</p></div><div class=\"fact\">{}</div></div>",
                if f.urgent { "bad" } else { "mute" },
                if f.urgent { "Look now" } else { "Changed" },
                esc(&f.target),
                esc(&f.reason),
                act
            ));
        }
        if !w.quarantined.is_empty() {
            b.push_str("<h3>In quarantine</h3><p class=\"sub\">Moved out of the web folder and locked. Restore puts the file back exactly as it was.</p>");
            for q in &w.quarantined {
                b.push_str(&format!(
                    "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\"><code>{}</code></div></div><div class=\"fact\">{}</div></div>",
                    esc(&q.original),
                    button_form("/webshell/restore", csrf, &[("name", &q.name)], "Restore", "ghost small")
                ));
            }
        }
        b.push_str("</div>");
    }
    if let Some(sp) = speed {
        b.push_str(&format!(
            "<div class=\"card\"><h2>Machine-speed alarm</h2><p class=\"sub\">Fires when one service account starts {} shell or download commands within {} minutes. It only alerts, and it never counts your own login. The watcher must be running; a command that starts and ends within a second can be missed, so the count is a minimum.</p>",
            sp.count, sp.minutes
        ));
        if sp.findings.is_empty() {
            b.push_str("<p class=\"sub\">No alarm so far.</p>");
        }
        for f in sp.findings.iter().take(10) {
            b.push_str(&format!(
                "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\"><span class=\"pill bad\">Look now</span> <code>{}</code></div><p class=\"sub\">{}</p></div></div>",
                esc(&f.target),
                esc(&f.reason)
            ));
        }
        b.push_str("</div>");
    }
    if let Some(list) = blocks {
        b.push_str("<div class=\"card\"><h2>Blocked by CrowdSec</h2>");
        if list.is_empty() {
            b.push_str("<p class=\"sub\">No address is blocked right now.</p>");
        }
        for x in list {
            b.push_str(&format!(
                "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\"><code>{}</code></div><p class=\"sub\">{} · {} left</p></div><div class=\"fact\">{}</div></div>",
                esc(&x.ip),
                esc(&x.reason),
                esc(&x.duration),
                button_form("/addon/unblock", csrf, &[("id", "crowdsec"), ("ip", &x.ip)], "Unblock", "ghost small")
            ));
        }
        b.push_str("</div>");
    }
    match report.and_then(|r| r.breakin.as_ref()) {
        None => b.push_str(
            "<div class=\"card\"><p>No check has run yet. Start one from the Overview.</p></div>",
        ),
        Some(x) => {
            b.push_str("<div class=\"grid2\">");
            b.push_str(&list_html("Users", &x.users));
            b.push_str(&list_html("SSH key fingerprints", &x.ssh_key_fingerprints));
            b.push_str(&list_html("Scheduled jobs", &x.scheduled_jobs));
            b.push_str(&list_html("Services", &x.services));
            b.push_str(&list_html("Listening ports", &x.listeners));
            b.push_str("</div>");
        }
    }
    layout("Monitor", "/monitor", &b, shell)
}

/// Traps: decoy files and the fake AI service, and what touched them.
#[must_use]
pub fn traps(
    st: Option<&crate::decoys::Status>,
    watch_age: Option<u64>,
    audit_on: bool,
    block_on: bool,
    csrf: &str,
    shell: &Shell,
) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Traps <small>fake things that nothing real uses</small></h1></div>\
<p class=\"sub wide\">Anything that touches a trap is up to no good. Traps only watch: Guard never fights back. \
A clever attacker may spot a trap, so they add to your protection and never replace it.</p>",
    );
    let Some(st) = st else {
        b.push_str("<div class=\"card\"><p>Guard could not read the trap state. Try again in a moment.</p></div>");
        return layout("Traps", "/traps", &b, shell);
    };
    if watch_age.is_none() {
        b.push_str("<p class=\"note bad\">The watcher is not running, so nothing here is being watched. Start it with <code>sudo guard watch</code>.</p>");
    }
    b.push_str("<div class=\"card\"><h2>Decoy secret files</h2>");
    if st.files.is_empty() {
        b.push_str("<p class=\"sub\">Fake keys and passwords in the places attackers look first. Each file is new, random and different on every server, and is skipped if a file is already there. Guard would plant:</p><ul>");
        for p in &st.would_plant {
            b.push_str(&format!("<li><code>{}</code></li>", esc(p)));
        }
        b.push_str("</ul>");
        b.push_str(&button_form(
            "/traps/do",
            csrf,
            &[("action", "plant")],
            "Plant decoy files",
            "btn",
        ));
    } else {
        b.push_str(
            "<p class=\"sub\">Planted. Reading, changing or deleting one raises an alert.</p>",
        );
        for f in &st.files {
            b.push_str(&format!("<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\"><code>{}</code></div></div><div class=\"fact\"><span class=\"pill {}\">{}</span></div></div>", esc(&f.path), if f.intact { "ok" } else { "bad" }, if f.intact { "In place" } else { "Touched" }));
        }
        if !st.reads_visible {
            b.push_str("<p class=\"note bad\">This disk does not record when files are read, so only changes and deletions are seen here.</p>");
        }
        b.push_str("<p class=\"sub\">Backup or virus-scan tools that read everything will also set these off.</p>");
        b.push_str(&button_form(
            "/traps/do",
            csrf,
            &[("action", "remove")],
            "Remove decoy files",
            "ghost",
        ));
    }
    b.push_str("</div>");
    b.push_str("<div class=\"card\"><h2>Fake AI service</h2>");
    b.push_str(&format!("<p class=\"sub\">Pretends to be an open model server on port {} for scanners that hunt unsecured AI services. It runs without privileges and only answers. <b>It opens that port to the internet</b>, so turn it on only if you want that. Someone only looking is noted quietly; someone trying to use it is urgent.</p>", st.ai_port));
    if st.ai_on {
        let (cls, word) = if st.ai_state == "running" {
            ("ok", "On and listening".to_owned())
        } else {
            (
                "bad",
                if st.ai_state.is_empty() {
                    "On, starting".to_owned()
                } else {
                    st.ai_state.clone()
                },
            )
        };
        b.push_str(&format!(
            "<p><span class=\"pill {cls}\">{}</span></p>",
            esc(&word)
        ));
        b.push_str(&button_form(
            "/traps/do",
            csrf,
            &[("action", "ai-off")],
            "Turn off",
            "ghost",
        ));
    } else {
        b.push_str(&button_form(
            "/traps/do",
            csrf,
            &[("action", "ai-on")],
            "Turn on",
            "btn",
        ));
    }
    b.push_str("</div><div class=\"card\"><h2>What touched them</h2>");
    if st.findings.is_empty() {
        b.push_str("<p class=\"sub\">Nothing yet.</p>");
    }
    for f in &st.findings {
        b.push_str(&format!(
            "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\"><span class=\"pill {}\">{}</span> <code>{}</code></div><p class=\"sub\">{}</p></div></div>",
            if f.urgent { "bad" } else { "mute" },
            if f.urgent { "Look now" } else { "Probe" },
            esc(&f.target),
            esc(&f.reason)
        ));
    }
    b.push_str("<p class=\"sub\">Turn on the phone alert for this in Settings. Guard cannot tell who read a file, only that it was touched.</p></div>");
    b.push_str("<div class=\"card\"><h2>Programs started from /tmp</h2><p class=\"sub\">Attackers drop a tool in <code>/tmp</code>, <code>/var/tmp</code>, <code>/dev/shm</code> or a web folder and run it. When this is on, Guard notices each time. It needs the Linux audit system (auditd) to be installed already.</p>");
    if audit_on {
        b.push_str("<p><span class=\"pill ok\">On</span></p>");
        b.push_str(&button_form(
            "/auditlog/off",
            csrf,
            &[],
            "Turn off",
            "ghost",
        ));
    } else {
        b.push_str(&button_form("/auditlog/on", csrf, &[], "Turn on", "btn"));
    }
    b.push_str("</div>");
    b.push_str("<div class=\"card\"><h2>Block who uses the trap</h2><p class=\"sub\">When on, an address that really uses the fake AI service, or presents a key that exists only in a decoy file here, cannot open new connections for 24 hours. Plain scanners are not blocked. Never blocked: private addresses and anyone with an open SSH session. Open connections are left alone, and every block ends by itself. The watcher must be running.</p>");
    if block_on {
        b.push_str("<p><span class=\"pill ok\">On</span></p>");
        b.push_str(&button_form(
            "/trapblock/off",
            csrf,
            &[],
            "Turn off and let everyone back in",
            "ghost",
        ));
    } else {
        b.push_str(&button_form("/trapblock/on", csrf, &[], "Turn on", "btn"));
    }
    b.push_str("</div>");
    b.push_str("<div class=\"card\"><h2>Proven to work</h2>");
    b.push_str(&proven_html(st));
    b.push_str("</div>");
    b.push_str("<div class=\"card\"><h2>Practice attack</h2><p class=\"sub\">Checks that Guard notices a touched decoy and that your alert reaches you. It uses throwaway files and touches nothing real. A practice alert is sent if you set up a channel.</p>");
    b.push_str(&button_form(
        "/drill/run",
        csrf,
        &[],
        "Run practice attack",
        "btn",
    ));
    b.push_str("</div>");
    layout("Traps", "/traps", &b, shell)
}

/// Which protections a practice attack proved, as opposed to ones that merely exist.
fn proven_html(st: &crate::decoys::Status) -> String {
    let exist = st.files.len() + usize::from(st.ai_on);
    if st.drill_at == 0 {
        return format!(
            "<p class=\"sub\"><b>{exist}</b> trap(s) are set up and <b>0</b> have been proven to raise an alert. Run a practice attack below to find out whether Guard really notices.</p>"
        );
    }
    let count = |w: &str| st.drill_steps.iter().filter(|(_, x)| x == w).count();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let age = crate::changes::age_words(now.saturating_sub(st.drill_at));
    let mut h = format!(
        "<p class=\"sub\">Last practice attack: {age}. <b>{}</b> worked, <b>{}</b> failed, <b>{}</b> not tried (not tried proves nothing).</p>",
        count("pass"),
        count("fail"),
        count("skip")
    );
    for (name, word) in &st.drill_steps {
        let (cls, text) = match word.as_str() {
            "pass" => ("ok", "Proven"),
            "fail" => ("bad", "Did not work"),
            _ => ("mute", "Not tried"),
        };
        h.push_str(&format!("<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\">{}</div></div><div class=\"fact\"><span class=\"pill {cls}\">{text}</span></div></div>", esc(name)));
    }
    h
}

/// A "coming later" screen that says what it will hold.
#[must_use]
pub fn coming_later(title: &str, active: &str, text: &str, shell: &Shell) -> String {
    layout(
        title,
        active,
        &format!(
            "<div class=\"top\"><h1>{}</h1><span class=\"pill mute\">Coming later</span></div><div class=\"card\"><p>{}</p></div>",
            esc(title),
            esc(text)
        ),
        shell,
    )
}

/// History screen.
#[must_use]
pub fn history(text: &str, csrf: &str, shell: &Shell) -> String {
    let since = button_form(
        "/changes/run",
        csrf,
        &[],
        "Show what changed since my last look",
        "btn",
    );
    let areas = button_form(
        "/areas/run",
        csrf,
        &[],
        "Group my results for an auditor",
        "ghost",
    );
    layout(
        "History",
        "/history",
        &format!(
            "<div class=\"top\"><h1>History <small>what Guard changed</small></h1></div><div class=\"card\"><h2>Since your last look</h2><p class=\"sub\">Compares a fresh check with the one saved last time and saves today as the new starting point.</p>{since}</div><div class=\"card\"><h2>For an auditor or customer</h2><p class=\"sub\">Groups your results by area, with the matching SOC 2 and ISO 27001 names. A guide, not an audit.</p>{areas}</div><div class=\"card\"><pre class=\"plan\">{}</pre></div>",
            esc(text)
        ),
        shell,
    )
}

impl Settings {
    /// The purpose key as a `'static` string from the known list.
    #[must_use]
    pub fn purpose_key(&self) -> Option<&'static str> {
        PURPOSES
            .iter()
            .find(|p| p.key == self.purpose)
            .map(|p| p.key)
    }
}

/// Settings: server purpose and where alerts go.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn settings(
    version: &str,
    port: u16,
    s: &Settings,
    csrf: &str,
    saved: bool,
    watch_age: Option<u64>,
    svc: Option<&crate::watchsvc::Status>,
    speed: Option<&crate::speed::Status>,
    shell: &Shell,
) -> String {
    let mut b = String::from("<div class=\"top\"><h1>Settings</h1></div>");
    if saved {
        b.push_str("<p class=\"banner okb\" role=\"status\">Saved.</p>");
    }
    b.push_str(&format!(
        "<div class=\"card\"><h2>Server purpose</h2><p class=\"sub\">{} · <a class=\"link\" href=\"/change-purpose\">change</a></p></div>",
        esc(purpose_of(s.purpose_key()).map_or("not chosen yet", |p| p.title))
    ));
    b.push_str(&format!(
        "<div class=\"card\"><h2>Alerts</h2>\
<p class=\"sub\">Choose where Guard should tell you about trouble. Your choice is saved on this server, and alerts leave the server at once.</p>{}\
<form method=\"post\" action=\"/settings/alerts\" class=\"stack\">{}\
<label>Send alerts to<select name=\"channel\">",
        watcher_line(watch_age),
        csrf_field(csrf)
    ));
    for (k, name) in settings::CHANNELS {
        let sel = if *k == s.channel { " selected" } else { "" };
        b.push_str(&format!(
            "<option value=\"{k}\"{sel}>{}</option>",
            esc(name)
        ));
    }
    let hint = if s.target.is_empty() {
        String::new()
    } else {
        format!(" ({})", esc(&s.masked_target()))
    };
    b.push_str(&format!(
        "</select></label>\
<label>Address or bot token{hint}<input type=\"text\" name=\"target\" autocomplete=\"off\" spellcheck=\"false\" placeholder=\"https://ntfy.sh/your-topic, or 123456:ABC... for Telegram\"></label>\
<label>Telegram chat number<input type=\"text\" name=\"chat\" autocomplete=\"off\" placeholder=\"only for Telegram, for example -1001234567\" value=\"{}\"></label>\
<fieldset><legend>Tell me about</legend>",
        esc(&s.chat)
    ));
    for (k, name) in settings::EVENTS {
        let on = if s.events.iter().any(|e| e == k) {
            " checked"
        } else {
            ""
        };
        b.push_str(&format!("<label class=\"check\"><input type=\"checkbox\" name=\"ev_{k}\" value=\"1\"{on}>{}</label>", esc(name)));
    }
    b.push_str("</fieldset><p class=\"note\">Leave the address empty to keep the one already saved.</p><button class=\"btn primary\" type=\"submit\">Save alert settings</button></form>");
    if s.channel != "none" {
        b.push_str("<form method=\"post\" action=\"/settings/test\" class=\"stack\">");
        b.push_str(&csrf_field(csrf));
        b.push_str("<button class=\"btn ghost\" type=\"submit\">Send a test alert</button></form>");
    }
    b.push_str("</div>");
    if let Some(sp) = speed {
        b.push_str(&format!(
            "<div class=\"card\"><h2>Machine-speed alarm</h2><p class=\"sub\">Alert when one service account (the web user, for example) starts this many shell or download commands within this many minutes. A person types about one every 20 seconds.</p>\
<form method=\"post\" action=\"/settings/speed\" class=\"stack\">{}<label>Commands<input type=\"number\" name=\"count\" min=\"3\" max=\"200\" value=\"{}\"></label><label>Within minutes<input type=\"number\" name=\"minutes\" min=\"1\" max=\"60\" value=\"{}\"></label><button class=\"btn ghost\" type=\"submit\">Save the limit</button></form></div>",
            csrf_field(csrf), sp.count, sp.minutes
        ));
    }
    b.push_str("<div class=\"card\"><h2>Watcher service</h2>");
    match svc {
        Some(v) if v.systemd => {
            let (txt, act, label) = if v.installed {
                (if v.active { "Installed and running. It starts on boot and restarts if it stops." } else { "Installed but not running right now." }, "remove", "Remove the service")
            } else {
                ("Not installed. Right now the watcher only runs if you start it by hand.", "install", "Run the watcher on boot")
            };
            b.push_str(&format!(
                "<p class=\"sub\">{txt}</p><form method=\"post\" action=\"/settings/service\" class=\"stack\">{}<input type=\"hidden\" name=\"action\" value=\"{act}\"><button class=\"btn ghost\" type=\"submit\">{label}</button></form>",
                csrf_field(csrf)
            ));
        }
        _ => b.push_str("<p class=\"sub\">This server does not use systemd, so Guard cannot add a service. Start the watcher with <code>sudo guard watch</code>.</p>"),
    }
    b.push_str("</div>");
    b.push_str(&format!(
        "<div class=\"card\"><div class=\"chead\"><h2>Use an AI assistant</h2></div>\
<p class=\"sub\">Paste this into Claude Code, Codex, Cursor or another assistant. It can look and plan; you approve every change yourself. \
Give it the <code>guard-agent</code> account, not root: an assistant with root can bypass every approval.</p>\
<pre id=\"assistant-text\">{}</pre>\
<button class=\"btn small\" type=\"button\" data-copy=\"assistant-text\">Copy the text</button> <span class=\"sub\" id=\"assistant-text-done\"></span></div>",
        esc(&crate::agent::ASSISTANT_PROMPT.replace('\n', " "))
    ));
    b.push_str(&format!(
        "<div class=\"card\"><h2>About</h2><dl><dt>Version</dt><dd>{}</dd>\
<dt>Address</dt><dd>127.0.0.1:{port} (this server only)</dd>\
<dt>Web process</dt><dd>unprivileged user, no root</dd>\
<dt>Levels, language</dt><dd>Coming later</dd></dl></div>",
        esc(version)
    ));
    layout("Settings", "/settings", &b, shell)
}

/// Emergency screen: rescue sheet and Undo last.
#[must_use]
pub fn emergency(locked: bool, out_on: bool, csrf: &str, shell: &Shell) -> String {
    let mut b = String::from("<div class=\"top\"><h1>Emergency</h1></div>");
    b.push_str("<div class=\"card\"><h2>If you think the server is hacked</h2><p class=\"sub\">Step 1 saves a copy of what is running, who is logged in, keys and logs, so nothing is lost. Step 2 blocks every incoming connection except from your own computer. Then rebuild the server from a clean image: a hacked server cannot be trusted again, even after cleaning.</p>");
    b.push_str(&button_form(
        "/emergency/evidence",
        csrf,
        &[],
        "1. Save evidence",
        "btn",
    ));
    if locked {
        b.push_str("<p class=\"note bad\">The server is locked now. It opens again by itself 15 minutes after locking, or press the button.</p>");
        b.push_str(&button_form(
            "/emergency/undo",
            csrf,
            &[],
            "Open the server again",
            "ghost",
        ));
    } else {
        b.push_str("<form method=\"post\" action=\"/emergency/lock\">");
        b.push_str(&csrf_field(csrf));
        b.push_str("<label>2. Your own computer's public address<input type=\"text\" name=\"ip\" placeholder=\"203.0.113.7\" maxlength=\"45\" required></label><p class=\"sub\">If you type the wrong address you lose this page and SSH. The lock lifts itself after 15 minutes, and a reboot also lifts it.</p><button class=\"btn danger\" type=\"submit\">Lock the server except for me</button></form>");
    }
    b.push_str("</div>");
    b.push_str("<div class=\"card\"><h2>Block strange outgoing connections</h2><p class=\"sub\">A hacked program has to connect out to send your files or take orders. While this is on, the server may start new connections only to ordinary ports (names, time, web, SSH). Your logins and website are not affected. A reboot turns it off.</p>");
    if out_on {
        b.push_str("<p class=\"note\">It is on now.</p>");
        b.push_str(&button_form(
            "/outbound/off",
            csrf,
            &[],
            "Turn it off",
            "ghost",
        ));
    } else {
        b.push_str(&button_form("/outbound/on", csrf, &[], "Turn it on", "btn"));
    }
    b.push_str("</div>");
    b.push_str(&rescue_box());
    b.push_str("<div class=\"card dangerzone\"><h2>Undo the last change</h2><p>Puts back what the last Guard fix changed.</p>");
    b.push_str(&button_form(
        "/undo",
        csrf,
        &[],
        "Undo the last change",
        "danger",
    ));
    b.push_str("</div>");
    layout("Emergency", "/emergency", &b, shell)
}

struct Item {
    name: &'static str,
    tool: &'static str,
    label: Label,
    what: &'static str,
    /// Module that can be turned on today; otherwise `when` says when it arrives.
    module: Option<&'static str>,
    when: &'static str,
    /// Add-on that Guard installs on request.
    addon: Option<&'static str>,
}

const fn now(name: &'static str, label: Label, what: &'static str, module: &'static str) -> Item {
    Item {
        name,
        tool: "built into Guard",
        label,
        what,
        module: Some(module),
        when: "",
        addon: None,
    }
}

const fn later(
    name: &'static str,
    tool: &'static str,
    label: Label,
    what: &'static str,
    when: &'static str,
) -> Item {
    Item {
        name,
        tool,
        label,
        what,
        module: None,
        when,
        addon: None,
    }
}

const fn addon(
    name: &'static str,
    tool: &'static str,
    label: Label,
    what: &'static str,
    id: &'static str,
) -> Item {
    Item {
        name,
        tool,
        label,
        what,
        module: None,
        when: "",
        addon: Some(id),
    }
}

const CATALOG: &[Item] = &[
    now(
        "Safe login",
        Label::Must,
        "Turns off passwords and root for SSH, so only keys get in.",
        "ssh.server",
    ),
    now(
        "Firewall",
        Label::Must,
        "Blocks every incoming port you did not allow. Your SSH port stays open.",
        "firewall.inbound",
    ),
    now(
        "Automatic security updates",
        Label::Must,
        "Installs Linux security updates by itself.",
        "updates.auto",
    ),
    now(
        "Admin account",
        Label::Must,
        "Sets up a normal admin user so you do not log in as root.",
        "user.admin",
    ),
    now(
        "Block password guessing",
        Label::Must,
        "Bans addresses that fail to log in again and again.",
        "ssh.bruteforce",
    ),
    now(
        "Close open databases and admin panels",
        Label::Must,
        "Closes database and admin ports the internet can reach with the firewall. Check from your own computer with guard outside.",
        "firewall.inbound",
    ),
    later(
        "Fix flaws being attacked right now",
        "CISA KEV list",
        Label::Must,
        "Flags installed software with a flaw attackers are using this week. Pending security updates show on the Updates page.",
        "updates",
    ),
    later(
        "Protect secrets and .env files",
        "built into Guard",
        Label::Must,
        "Finds passwords and keys other users on the server can read and locks them to their owner. You see the list first and can put it all back.",
        "secrets",
    ),
    later(
        "Tighten scheduled jobs and SSH key lists",
        "built into Guard",
        Label::Optional,
        "Finds cron files and authorized_keys lists that other users can edit, and removes that right. You see the list first and can put it all back.",
        "perms",
    ),
    now(
        "Hardened network settings",
        Label::Optional,
        "Safer kernel network settings against spoofing and redirects.",
        "kernel.sysctl",
    ),
    later(
        "Alerts to your phone",
        "ntfy, Telegram, webhook",
        Label::Optional,
        "Tells you about a new login, a new open port, a full disk or high CPU. Choose where in Settings, then run sudo guard watch.",
        "settings",
    ),
    later(
        "Fake-secret decoys",
        "built into Guard",
        Label::Optional,
        "Fake keys and files that raise an alarm the moment someone touches them. Set up on the Traps page.",
        "traps",
    ),
    addon(
        "Easy HTTPS for your app",
        "Caddy",
        Label::Optional,
        "Puts your website or app on a real https address and keeps the certificate renewed by itself. You add one name and the port your app uses. Needs the name to point at this server.",
        "caddy",
    ),
    addon(
        "Encrypted backups",
        "restic",
        Label::Must,
        "Backs up your files to a folder on this machine, encrypted, and proves every week that a file can really be restored. A backup you never tested is only a hope. Needs a second disk or mounted share to be worth much.",
        "restic",
    ),
    later(
        "Website check",
        "built into Guard",
        Label::Optional,
        "Looks at the websites this server hosts: certificate, security headers, cookies, redirects, what the site gives away and open ports. Only your own sites, nothing leaves the server.",
        "sitecheck",
    ),
    addon(
        "Leaked-key scan",
        "TruffleHog",
        Label::Optional,
        "Looks through folders you pick for passwords and keys left in files (.env files, old backups, code). Shows the kind of key, the file and the line, never the key. No key leaves this server unless you switch on live checking.",
        "trufflehog",
    ),
    addon(
        "File change check",
        "AIDE",
        Label::Optional,
        "Takes a snapshot of your system files and tells you which ones changed since, so a hidden change cannot go unseen. It only reports. The first snapshot takes a few minutes.",
        "aide",
    ),
    later(
        "Web shell watch",
        "built into Guard",
        Label::Optional,
        "Warns when a web server starts a shell, or a script appears in an upload folder or changes. Results show on Monitor, where you can quarantine a file and restore it. Turn on its phone alert in Settings; the watcher must be running.",
        "settings",
    ),
    later(
        "Secret and AI-setup scan",
        "built into Guard",
        Label::Optional,
        "Finds leaked keys and risky AI assistant setups, then tightens file permissions with an undo. Shown on Fixes.",
        "secrets",
    ),
    later(
        "Code watch",
        "OSV (api.osv.dev)",
        Label::Optional,
        "Warns when a package your project uses gets a known vulnerability. Off until you choose folders; sends only package names and versions, once a day. Set up on the Code watch page.",
        "code",
    ),
    addon(
        "Web firewall (Apache)",
        "ModSecurity, OWASP rules",
        Label::Optional,
        "Recognises common web attacks such as SQL injection in requests to your Apache sites. Starts in detect-only mode, so nothing is blocked until you choose to. Needs Apache already installed.",
        "modsecurity",
    ),
    later(
        "Practice attacks (guard drill)",
        "built into Guard",
        Label::Optional,
        "Harmless tests that prove your decoys and alerts really work. Run it from Traps or with sudo guard drill.",
        "traps",
    ),
    later(
        "Hide SSH behind a private network",
        "WireGuard, Tailscale",
        Label::Advanced,
        "Closes SSH to the internet so only your private network can reach it. Two steps: first the private network is set up beside normal SSH, then public SSH is closed, only if you are logged in through the private network, with a 5 minute timer that undoes it unless you confirm from a new private login.",
        "private",
    ),
    later(
        "Hardware or passkey SSH keys",
        "FIDO2",
        Label::Advanced,
        "Your login key lives on a physical device and cannot be copied. Guard checks whether any login key is hardware-backed (see ACCT-005 on Fixes); create one with ssh-keygen -t ed25519-sk. The Hardware keys page explains the steps and checks a public key you paste.",
        "hwkeys",
    ),
    later(
        "Lock outgoing traffic",
        "built into Guard",
        Label::Advanced,
        "Only allowed programs can talk out, which stops many hacks from phoning home.",
        "outbound",
    ),
    later(
        "Machine-speed alarm",
        "built into Guard",
        Label::Advanced,
        "Warns when a service account such as the web user starts many shell or download commands in a few minutes, far faster than a person. It only alerts. Set the limit in Settings; alarms show on Monitor.",
        "settings",
    ),
    later(
        "Trap services",
        "built into Guard",
        Label::Advanced,
        "A fake open AI model server that only scanners and attackers touch. Set up on the Traps page; it opens a port.",
        "traps",
    ),
    addon(
        "Shared attacker blocklist",
        "CrowdSec",
        Label::Advanced,
        "Blocks addresses other servers already caught attacking. Installed when you press Add; removable.",
        "crowdsec",
    ),
    later(
        "Block who uses the trap",
        "built into Guard",
        Label::Advanced,
        "Blocks, for 24 hours, an address that really uses the fake AI service or a decoy key. Shows its list from the command line. Off by default. Set up on the Traps page.",
        "traps",
    ),
    later(
        "Container watch",
        "built into Guard",
        Label::Advanced,
        "Alerts when a container appears that was not there before, or a name starts using a different image. It only tells you; turn on its phone alert in Settings and keep the watcher running.",
        "settings",
    ),
    later(
        "Temporary access keys",
        "built into Guard",
        Label::Advanced,
        "Keys that expire by themselves, and a list of who can log in.",
        "access",
    ),
    later(
        "Rebuild file (guard.toml)",
        "built into Guard",
        Label::Advanced,
        "Writes a file that sets a new server up like this one. Recovery after a hack is a rebuild. Export it and read the steps on the Rebuild file page; nothing is run for you.",
        "rebuild",
    ),
    later(
        "Compliance reports",
        "CIS, PCI DSS, SOC 2, ISO 27001",
        Label::Advanced,
        "Groups your results by area (who can log in, what the internet can reach, and so on) with the matching SOC 2 and ISO 27001 names. A guide, not an audit. On the History page.",
        "history",
    ),
    later(
        "Many servers from one file",
        "built into Guard",
        Label::Advanced,
        "One table for many servers. Collect each server's report yourself (ssh host sudo guard check --json) and put the files in one folder; the Many servers page reads them. Guard holds no key to any other server.",
        "fleet",
    ),
];

fn module_state(report: Option<&CheckReport>, module: &str) -> (&'static str, &'static str) {
    let Some(r) = report else {
        return ("Not checked yet", "mute");
    };
    let mine: Vec<&GuardFinding> = r
        .findings
        .iter()
        .filter(|f| f.fix_id.as_deref() == Some(module))
        .collect();
    if mine.is_empty() {
        ("Not checked", "mute")
    } else if mine.iter().any(|f| f.status == Status::Fail) {
        ("Off", "bad")
    } else if mine.iter().any(|f| f.status == Status::Unknown) {
        ("Could not check", "mute")
    } else {
        ("On", "ok")
    }
}

/// Add-ons grouped Must / Optional / Advanced, with what can be turned on today.
#[must_use]
pub fn addons(
    report: Option<&CheckReport>,
    views: &[(&str, View)],
    csrf: &str,
    shell: &Shell,
) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Add-ons <small>choose what protects this server</small></h1></div>\
<p class=\"sub wide\">Nothing is turned on for you. <b>Must</b> means leaving it out puts the server at clear risk. \
<b>Optional</b> is worth it on most servers. <b>Advanced</b> is extra protection that needs care. \
An add-on that is off installs nothing and uses no memory.</p>",
    );
    if report.is_none() {
        b.push_str("<p class=\"note\">Run the check from the Overview first so Guard can tell which are already on.</p>");
    }
    let me = purpose_of(shell.purpose);
    if let Some(p) = me {
        b.push_str(&format!("<p class=\"note\">Recommendations are for: <b>{}</b> · <a class=\"link\" href=\"/change-purpose\">change</a></p>", esc(p.title)));
    } else {
        b.push_str("<p class=\"note\">Tell Guard what this server is for and it will mark the add-ons that fit. <a class=\"link\" href=\"/change-purpose\">Choose</a></p>");
    }
    for (label, blurb) in [
        (Label::Must, "Every server needs these."),
        (Label::Optional, "Pick the ones that fit your server."),
        (
            Label::Advanced,
            "For people who know what they are changing.",
        ),
    ] {
        let items: Vec<&Item> = CATALOG.iter().filter(|i| i.label == label).collect();
        let ready = items
            .iter()
            .filter(|i| {
                i.module.is_some()
                    || i.addon.is_some()
                    || i.when == "settings"
                    || i.when == "traps"
                    || i.when == "secrets"
                    || i.when == "perms"
                    || i.when == "code"
                    || i.when == "access"
                    || i.when == "history"
                    || i.when == "outbound"
                    || i.when == "updates"
                    || i.when == "rebuild"
                    || i.when == "fleet"
                    || i.when == "hwkeys"
                    || i.when == "sitecheck"
                    || i.when == "private"
            })
            .count();
        b.push_str(&format!(
            "<div class=\"card\"><div class=\"chead\"><h2>{} <span class=\"count\">{}</span></h2><span class=\"sub\">{blurb} {ready} can be turned on today.</span></div>",
            label.as_str(),
            items.len()
        ));
        for i in items {
            let mut extra = String::new();
            let (right, state) = match (i.module, i.addon) {
                (None, Some(id)) => match views.iter().find(|(k, _)| *k == id).map(|(_, v)| v) {
                    None => (
                        "<span class=\"you\">Not available right now</span>".to_owned(),
                        String::new(),
                    ),
                    Some(v) => addon_cell(id, v, csrf, &mut extra),
                },
                (Some(m), _) => {
                    let (s, cls) = module_state(report, m);
                    let btn = if s == "Off" {
                        button_form(
                            "/fix/plan",
                            csrf,
                            &[("module", m)],
                            "Turn on",
                            "primary small",
                        )
                    } else {
                        String::new()
                    };
                    (btn, format!(" <span class=\"st {cls}\">{s}</span>"))
                }
                (None, None) if i.when == "settings" => (
                    "<a class=\"btn ghost small\" href=\"/settings\">Set up in Settings</a>"
                        .to_owned(),
                    String::new(),
                ),
                (None, None) if i.when == "secrets" => (
                    button_form("/secrets/plan", csrf, &[], "Review fix", "primary small"),
                    String::new(),
                ),
                (None, None) if i.when == "perms" => (
                    button_form("/perms/plan", csrf, &[], "Review fix", "primary small"),
                    String::new(),
                ),
                (None, None) if i.when == "sitecheck" => (
                    "<a class=\"btn ghost small\" href=\"/sitecheck\">Open Website check</a>"
                        .to_owned(),
                    String::new(),
                ),
                (None, None) if i.when == "updates" => (
                    "<a class=\"btn ghost small\" href=\"/updates\">Open Updates</a>".to_owned(),
                    String::new(),
                ),
                (None, None) if i.when == "access" => (
                    "<a class=\"btn ghost small\" href=\"/access\">Open Access</a>".to_owned(),
                    String::new(),
                ),
                (None, None) if i.when == "history" => (
                    "<a class=\"btn ghost small\" href=\"/history\">Open History</a>".to_owned(),
                    String::new(),
                ),
                (None, None) if i.when == "outbound" => (
                    "<a class=\"btn ghost small\" href=\"/outbound\">Open Outgoing lock</a>"
                        .to_owned(),
                    String::new(),
                ),
                (None, None) if i.when == "rebuild" => (
                    "<a class=\"btn ghost small\" href=\"/rebuild\">Open Rebuild file</a>"
                        .to_owned(),
                    String::new(),
                ),
                (None, None) if i.when == "fleet" => (
                    "<a class=\"btn ghost small\" href=\"/fleet\">Open Many servers</a>".to_owned(),
                    String::new(),
                ),
                (None, None) if i.when == "hwkeys" => (
                    "<a class=\"btn ghost small\" href=\"/hwkeys\">Open Hardware keys</a>"
                        .to_owned(),
                    String::new(),
                ),
                (None, None) if i.when == "private" => (
                    "<a class=\"btn ghost small\" href=\"/private\">Open Private SSH</a>"
                        .to_owned(),
                    String::new(),
                ),
                (None, None) if i.when == "code" => (
                    "<a class=\"btn ghost small\" href=\"/code\">Set up Code watch</a>".to_owned(),
                    String::new(),
                ),
                (None, None) if i.when == "traps" => (
                    "<a class=\"btn ghost small\" href=\"/traps\">Set up in Traps</a>".to_owned(),
                    String::new(),
                ),
                (None, None) => (
                    format!(
                        "<span class=\"you\">Not available yet · {}</span>",
                        esc(i.when)
                    ),
                    String::new(),
                ),
            };
            let rec = if me.is_some_and(|p| p.extra.contains(&i.name)) {
                " <span class=\"badge rec\">Recommended</span>"
            } else {
                ""
            };
            b.push_str(&format!(
                "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\">{} {}{rec}{state} <span class=\"dim\">{}</span></div><p class=\"sub\">{}</p></div><div class=\"fact\">{right}</div></div>",
                esc(i.name),
                badge(i.label),
                esc(i.tool),
                esc(i.what)
            ));
            b.push_str(&extra);
        }
        b.push_str("</div>");
    }
    layout("Add-ons", "/addons", &b, shell)
}

fn purpose_card(csrf: &str) -> String {
    let mut s = String::from(
        "<div class=\"card\"><h2>What is this server for?</h2>\
<p class=\"sub\">Guard uses your answer to suggest the right protections. It changes nothing, and you can change your answer later.</p><div class=\"choices\">",
    );
    for p in PURPOSES {
        s.push_str(&format!(
            "<form method=\"post\" action=\"/purpose\">{}<input type=\"hidden\" name=\"purpose\" value=\"{}\"><button class=\"choice\" type=\"submit\"><b>{}</b><span>{}</span></button></form>",
            csrf_field(csrf), p.key, esc(p.title), esc(p.blurb)
        ));
    }
    s.push_str("</div></div>");
    s
}

/// Screen to pick or change the server's purpose.
#[must_use]
pub fn choose_purpose(csrf: &str, shell: &Shell) -> String {
    layout(
        "Server purpose",
        "/settings",
        &format!(
            "<div class=\"top\"><h1>Server purpose</h1></div>{}",
            purpose_card(csrf)
        ),
        shell,
    )
}

fn watcher_line(age: Option<u64>) -> String {
    match age {
        Some(a) if a < 300 => format!("<p class=\"watch ok\"><b>Watcher is running.</b> Last look {a} seconds ago.</p>"),
        Some(a) => format!("<p class=\"watch bad\"><b>Watcher stopped.</b> Last look {} minutes ago. Start it with <code>sudo guard watch</code>.</p>", a / 60),
        None => "<p class=\"watch bad\"><b>Watcher has not run yet.</b> Alerts are only sent while it runs. Start it with <code>sudo guard watch</code>.</p>".to_owned(),
    }
}

/// Result of "Send a test alert".
#[must_use]
pub fn alert_test_result(ok: bool, text: &str, shell: &Shell) -> String {
    let (title, cls) = if ok {
        ("Test alert sent", "ok")
    } else {
        ("Test alert not delivered", "bad")
    };
    layout(
        title,
        "/settings",
        &format!(
            "<div class=\"top\"><h1>{title}</h1><span class=\"pill {cls}\">{}</span></div><div class=\"card\"><p>{}</p>{}<p><a class=\"btn primary\" href=\"/settings\">Back to settings</a></p></div>",
            if ok { "ok" } else { "failed" },
            esc(&sanitize::clean(text)),
            if ok {
                "<p class=\"sub\">Check your phone or channel now.</p>"
            } else {
                ""
            }
        ),
        shell,
    )
}

/// Updates: Guard's version, Linux packages waiting (security first), and add-on versions.
#[must_use]
pub fn updates(
    st: Option<&crate::updates::Status>,
    refreshed: bool,
    csrf: &str,
    shell: &Shell,
) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Updates <small>what is out of date, security fixes first</small></h1></div>",
    );
    if refreshed {
        b.push_str("<p class=\"banner okb\" role=\"status\">The package lists were refreshed.</p>");
    }
    let Some(st) = st else {
        b.push_str("<div class=\"card\"><p class=\"sub\">Guard could not read the update state just now. Try again in a moment.</p></div>");
        return layout("Updates", "/updates", &b, shell);
    };
    b.push_str(&format!(
        "<div class=\"card\"><h2>Guard <small>version {}</small></h2><p class=\"sub\">Guard never updates itself and never looks for new versions unless you press a button here or turn on the <a href=\"/updatecheck\">version notice</a>. Pressing a button asks GitHub (this project's own releases) and nothing about this server is sent. An update is downloaded, its checksum is compared with the release's list, its signature is checked when <code>cosign</code> is installed, and the old program is kept so you can go back.</p>",
        esc(&st.guard)
    ));
    b.push_str("<div class=\"row\">");
    b.push_str(&button_form(
        "/updates/guard/check",
        csrf,
        &[],
        "Look for a new version",
        "ghost",
    ));
    b.push_str(&button_form(
        "/updates/guard/install",
        csrf,
        &[],
        "Update Guard now",
        "btn",
    ));
    b.push_str(&button_form(
        "/updates/guard/rollback",
        csrf,
        &[],
        "Go back to the previous version",
        "ghost",
    ));
    b.push_str("</div></div>");
    b.push_str("<div class=\"card\"><h2>Linux updates</h2>");
    if !st.apt {
        b.push_str("<p class=\"sub\">This server does not use apt (Debian or Ubuntu), so Guard cannot list its updates here.</p>");
    } else {
        let sec = st.pending.iter().filter(|p| p.security).count();
        let other = st.pending.len() - sec;
        if st.reboot {
            b.push_str("<p class=\"note bad\">A restart is needed to finish updates that are already installed.</p>");
        }
        if st.pending.is_empty() {
            b.push_str(
                "<p class=\"sub\">Everything the package lists know about is installed.</p>",
            );
        } else {
            b.push_str(&format!(
                "<p class=\"sub\"><span class=\"pill {}\">{sec} security</span> <span class=\"pill mute\">{other} other</span> waiting{}</p>",
                if sec > 0 { "bad" } else { "mute" },
                if st.truncated { " (first 200 shown)" } else { "" }
            ));
            for p in st.pending.iter().take(25) {
                b.push_str(&format!(
                    "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\"><span class=\"pill {}\">{}</span> <code>{}</code></div><p class=\"sub\">{} to {}</p></div></div>",
                    if p.security { "bad" } else { "mute" },
                    if p.security { "Security" } else { "Update" },
                    esc(&p.name),
                    if p.from.is_empty() { "new".to_owned() } else { esc(&p.from) },
                    esc(&p.to)
                ));
            }
            if st.pending.len() > 25 {
                b.push_str(&format!(
                    "<p class=\"sub\">and {} more.</p>",
                    st.pending.len() - 25
                ));
            }
        }
        let age = match st.list_age_days {
            Some(0) => "The package lists were refreshed today.".to_owned(),
            Some(d) => format!("The package lists were refreshed {d} day(s) ago."),
            None => "It is not known when the package lists were last refreshed.".to_owned(),
        };
        b.push_str(&format!(
            "<p class=\"sub\">{age} Linux security updates should install by themselves: turn that on under Fixes (Automatic security updates). Refreshing asks your Linux distribution's own servers, as any update check does, and sends nothing else.</p>"
        ));
        b.push_str(&button_form(
            "/updates/refresh",
            csrf,
            &[],
            "Check for new updates",
            "ghost",
        ));
    }
    b.push_str("</div>");
    if let Some(c) = &st.crowdsec {
        b.push_str(&format!(
            "<div class=\"card\"><h2>CrowdSec <small>add-on</small></h2><p class=\"sub\">Installed version {}. Newest in its repository: {}.</p>",
            if c.installed.is_empty() { "unknown".to_owned() } else { esc(&c.installed) },
            if c.candidate.is_empty() { "unknown (refresh the lists first)".to_owned() } else { esc(&c.candidate) }
        ));
        let mut btns = String::new();
        if !c.candidate.is_empty() && c.candidate != c.installed {
            btns.push_str(&button_form(
                "/addon/plan",
                csrf,
                &[("id", "crowdsec"), ("action", "update")],
                "Update CrowdSec",
                "primary small",
            ));
        } else if !c.installed.is_empty() {
            b.push_str("<p class=\"sub\">Up to date.</p>");
        }
        if !c.previous.is_empty() {
            b.push_str(&format!(
                "<p class=\"sub\">Before the last update: {}.</p>",
                esc(&c.previous.join(", "))
            ));
            btns.push_str(&button_form(
                "/addon/plan",
                csrf,
                &[("id", "crowdsec"), ("action", "rollback")],
                "Go back to that version",
                "ghost small",
            ));
        }
        if !btns.is_empty() {
            b.push_str(&format!("<div class=\"row\">{btns}</div>"));
        }
        b.push_str("</div>");
    }
    layout("Updates", "/updates", &b, shell)
}

/// Right-hand cell, state chip and any extra lines for an installable add-on.
fn addon_cell(id: &str, v: &View, csrf: &str, extra: &mut String) -> (String, String) {
    match v.state.as_str() {
        "working" => {
            let word = match v.action.as_str() {
                "remove" => "Removing…",
                "update" => "Updating…",
                "rollback" => "Going back…",
                _ => "Installing…",
            };
            if !v.log.is_empty() {
                extra.push_str(&format!("<pre class=\"plan joblog\">{}</pre>", esc(&v.log)));
            }
            (
                String::from(
                    "<span class=\"you\">Please wait. This page updates by itself.</span>",
                ),
                format!(" <span class=\"st mute\">{word}</span>"),
            )
        }
        "installed" if id == "restic" => {
            let mut btns =
                String::from("<a class=\"btn small\" href=\"/backup\">Manage backups</a>");
            btns.push_str(&button_form(
                "/addon/plan",
                csrf,
                &[("id", id), ("action", "remove")],
                "Remove",
                "ghost small",
            ));
            (btns, " <span class=\"st ok\">On</span>".to_owned())
        }
        "installed" if id == "modsecurity" => {
            let mut btns =
                String::from("<a class=\"btn small\" href=\"/webfw\">Open Web firewall</a>");
            btns.push_str(&button_form(
                "/addon/plan",
                csrf,
                &[("id", id), ("action", "remove")],
                "Remove",
                "ghost small",
            ));
            (btns, " <span class=\"st ok\">On</span>".to_owned())
        }
        "installed" if id == "trufflehog" => {
            let mut btns =
                String::from("<a class=\"btn small\" href=\"/leakscan\">Open Leaked-key scan</a>");
            btns.push_str(&button_form(
                "/addon/plan",
                csrf,
                &[("id", id), ("action", "remove")],
                "Remove",
                "ghost small",
            ));
            (btns, " <span class=\"st ok\">Added</span>".to_owned())
        }
        "installed" if id == "caddy" => {
            let mut btns = String::from("<a class=\"btn small\" href=\"/https\">Manage sites</a>");
            btns.push_str(&button_form(
                "/addon/plan",
                csrf,
                &[("id", id), ("action", "remove")],
                "Remove",
                "ghost small",
            ));
            (btns, " <span class=\"st ok\">On</span>".to_owned())
        }
        "installed" if id == "aide" => {
            let mut btns = button_form("/aide/check", csrf, &[], "Check files now", "btn small");
            btns.push_str(&button_form(
                "/aide/accept",
                csrf,
                &[],
                "Accept changes",
                "ghost small",
            ));
            btns.push_str(&button_form(
                "/addon/plan",
                csrf,
                &[("id", id), ("action", "remove")],
                "Remove",
                "ghost small",
            ));
            (btns, " <span class=\"st ok\">On</span>".to_owned())
        }
        "installed" => (
            button_form(
                "/addon/plan",
                csrf,
                &[("id", id), ("action", "remove")],
                "Remove",
                "ghost small",
            ),
            " <span class=\"st ok\">On</span>".to_owned(),
        ),
        "failed" => {
            extra.push_str(&format!(
                "<p class=\"note bad\">The last try did not work: {}</p>",
                esc(&v.msg)
            ));
            if !v.log.is_empty() {
                extra.push_str(&format!("<pre class=\"plan joblog\">{}</pre>", esc(&v.log)));
            }
            let mut btns = button_form(
                "/addon/plan",
                csrf,
                &[("id", id), ("action", "install")],
                "Try again",
                "primary small",
            );
            if v.action == "remove" {
                btns.push_str(&button_form(
                    "/addon/plan",
                    csrf,
                    &[("id", id), ("action", "remove")],
                    "Remove",
                    "ghost small",
                ));
            }
            (btns, " <span class=\"st bad\">Failed</span>".to_owned())
        }
        "unsupported" => (
            format!("<span class=\"you\">{}</span>", esc(&v.msg)),
            String::new(),
        ),
        _ => {
            if v.msg.starts_with("failed") {
                extra.push_str(&format!(
                    "<p class=\"note bad\">The last try did not work: {}</p>",
                    esc(&v.msg)
                ));
                if !v.log.is_empty() {
                    extra.push_str(&format!("<pre class=\"plan joblog\">{}</pre>", esc(&v.log)));
                }
            }
            (
                button_form(
                    "/addon/plan",
                    csrf,
                    &[("id", id), ("action", "install")],
                    "Add",
                    "primary small",
                ),
                " <span class=\"st mute\">Not installed</span>".to_owned(),
            )
        }
    }
}

/// Review of an add-on install or removal: exact steps, then the button.
#[must_use]
pub fn addon_review(
    id: &str,
    action: &str,
    plan: &str,
    hash: &str,
    csrf: &str,
    shell: &Shell,
) -> String {
    let go = match action {
        "remove" => "Remove it now",
        "update" => "Update it now",
        "rollback" => "Go back now",
        _ => "Install it now",
    };
    let mut b = format!(
        "<div class=\"top\"><h1>Review <small>{}</small></h1></div>\
<div class=\"card\"><h2>Exactly what will run</h2><p class=\"sub\">Nothing has happened yet. Guard runs these steps one after another and stops at the first problem.</p><pre class=\"plan\">{}</pre></div>",
        esc(id),
        esc(plan)
    );
    b.push_str("<div class=\"row\">");
    b.push_str(&button_form(
        "/addon/run",
        csrf,
        &[("id", id), ("action", action), ("hash", hash)],
        go,
        "primary",
    ));
    b.push_str("<a class=\"btn ghost\" href=\"/addons\">Cancel</a></div>");
    layout("Review add-on", "/addons", &b, shell)
}

/// Review page for locking secret files, with a put-back button when something was locked before.
#[must_use]
pub fn secrets_review(
    plan: &str,
    hash: &str,
    restorable: usize,
    csrf: &str,
    shell: &Shell,
) -> String {
    let mut b = format!(
        "<div class=\"top\"><h1>Protect secret files</h1></div>\
<div class=\"card\"><h2>Exactly what will change</h2><p class=\"sub\">Nothing has happened yet. Only permissions change; no file is read, moved or edited.</p><pre class=\"plan\">{}</pre>\
<h4>What might break</h4><p>A program that runs as another user and reads one of these files through group access will stop being able to. If that happens, press Put back, or give that program its own copy.</p></div>",
        esc(plan)
    );
    b.push_str("<div class=\"row\">");
    if !plan.starts_with("Nothing to lock") {
        b.push_str(&button_form(
            "/secrets/lock",
            csrf,
            &[("hash", hash)],
            "Lock these files",
            "primary",
        ));
    }
    if restorable > 0 {
        b.push_str(&button_form(
            "/secrets/restore",
            csrf,
            &[],
            &format!("Put back {restorable} locked file(s)"),
            "ghost",
        ));
    }
    b.push_str("<a class=\"btn ghost\" href=\"/fixes\">Back</a></div>");
    layout("Protect secret files", "/fixes", &b, shell)
}

/// Review screen for tightening scheduled-job and SSH key-list permissions.
#[must_use]
pub fn perms_review(
    plan: &str,
    hash: &str,
    restorable: usize,
    csrf: &str,
    shell: &Shell,
) -> String {
    let mut b = format!(
        "<div class=\"top\"><h1>Tighten scheduled jobs and SSH key lists</h1></div>\
<div class=\"card\"><h2>Exactly what will change</h2><p class=\"sub\">Nothing has happened yet. Only permissions change; no file is read, moved or edited.</p><pre class=\"plan\">{}</pre>\
<h4>What might break</h4><p>A program that edits one of these files while running as a different user will be refused. That is the point, but if you rely on it, press Put back.</p></div>",
        esc(plan)
    );
    b.push_str("<div class=\"row\">");
    if !plan.starts_with("Nothing to tighten") {
        b.push_str(&button_form(
            "/perms/apply",
            csrf,
            &[("hash", hash)],
            "Tighten these",
            "primary",
        ));
    }
    if restorable > 0 {
        b.push_str(&button_form(
            "/perms/restore",
            csrf,
            &[],
            &format!("Put back {restorable} change(s)"),
            "ghost",
        ));
    }
    b.push_str("<a class=\"btn ghost\" href=\"/fixes\">Back</a></div>");
    layout("Tighten permissions", "/fixes", &b, shell)
}

/// A page that shows a block of text from the server (always escaped), with a way back.
#[must_use]
pub fn text_report(title: &str, back: &str, text: &str, shell: &Shell) -> String {
    layout(
        title,
        back,
        &format!(
            "<div class=\"top\"><h1>{}</h1></div><div class=\"card\"><pre class=\"plan\">{}</pre><a class=\"btn ghost\" href=\"{back}\">Back</a></div>",
            esc(title),
            esc(text)
        ),
        shell,
    )
}

/// Temporary SSH keys: give access that ends by itself, and take it back.
#[must_use]
pub fn access(list: &str, csrf: &str, shell: &Shell) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Access <small>keys that stop working by themselves</small></h1></div>\
<p class=\"sub wide\">Give a helper, a contractor or an AI assistant a login that ends on its own. The server itself enforces the end time, even if Guard is off. \
Port forwarding is not allowed for these keys. Paste the <b>public</b> key only (the <code>.pub</code> file).</p>",
    );
    b.push_str("<div class=\"card\"><h2>Give temporary access</h2><form method=\"post\" action=\"/access/add\">");
    b.push_str(&csrf_field(csrf));
    b.push_str("<div class=\"stack\"><label>Server user<input type=\"text\" name=\"user\" placeholder=\"admin\" maxlength=\"32\" required></label>\
<label>Hours it lasts (1 to 720)<input type=\"number\" name=\"hours\" value=\"4\" min=\"1\" max=\"720\" required></label>\
<label>Their public key<input type=\"text\" name=\"key\" placeholder=\"ssh-ed25519 AAAA...\" maxlength=\"4000\" required></label></div>\
<button class=\"btn primary\" type=\"submit\">Give access</button></form><p class=\"sub\">Root is refused: use a normal admin user.</p></div>");
    b.push_str("<div class=\"card\"><h2>Hide SSH behind a private network</h2><p class=\"sub\">Close SSH to the internet so only your own devices, through WireGuard or Tailscale, can reach it. Two steps with a 5 minute undo.</p><a class=\"btn ghost small\" href=\"/private\">Open Private SSH</a></div>");
    b.push_str("<div class=\"card\"><h2>Temporary keys now</h2>");
    let rows: Vec<Vec<&str>> = list
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|f| f.len() >= 5 && f[0].len() == 8)
        .collect();
    if rows.is_empty() {
        b.push_str("<p class=\"sub\">None.</p>");
    }
    for f in &rows {
        let state = if f[1] == "expired" {
            "<span class=\"badge unk\">Expired</span>"
        } else {
            "<span class=\"badge rec\">Active</span>"
        };
        b.push_str(&format!(
            "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\">{state} <code>{}</code> <span class=\"dim\">{}</span></div><p class=\"sub\">Ends {} (server time, UTC) · {}</p></div><div class=\"fact\">{}</div></div>",
            esc(f[0]),
            esc(f[4..].join(" ").as_str()),
            esc(&nice_stamp(f[3])),
            esc(f.last().copied().unwrap_or("")),
            button_form("/access/revoke", csrf, &[("id", f[0])], "Remove now", "ghost small")
        ));
    }
    if rows.iter().any(|f| f[1] == "expired") {
        b.push_str(&button_form(
            "/access/prune",
            csrf,
            &[],
            "Clean up expired keys",
            "btn small",
        ));
    }
    b.push_str("</div>");
    layout("Access", "/access", &b, shell)
}

/// `20261218173000Z` as `2026-12-18 17:30`; anything else is returned unchanged.
fn nice_stamp(s: &str) -> String {
    let d = s.trim_end_matches('Z');
    if d.len() == 14 && d.chars().all(|c| c.is_ascii_digit()) {
        format!(
            "{}-{}-{} {}:{}",
            &d[0..4],
            &d[4..6],
            &d[6..8],
            &d[8..10],
            &d[10..12]
        )
    } else {
        s.to_owned()
    }
}

/// Domain check: email protection, DNSSEC, CAA, dangling names and certificate expiry. Opt-in, uses the internet.
#[must_use]
pub fn domain_page(last: Option<&crate::domaincheck::Report>, csrf: &str, shell: &Shell) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Domain check <small>email protection, DNSSEC, certificate</small></h1></div>",
    );
    b.push_str("<p class=\"sub wide\"><b>This is the one page that sends something off the server.</b> When you press the button, Guard sends the domain you type, and the names of its common subdomains (www, mail, app, api and similar), to the public DNS service of Cloudflare (cloudflare-dns.com), and connects to the domain on port 443 to read its certificate. Nothing else leaves the server and nothing is changed. It is refused when offline mode is on. Use it only for domains you own or manage.</p>");
    b.push_str(&format!(
        "<div class=\"card\"><form method=\"post\" action=\"/domain/check\">{}<label>Domain<input type=\"text\" name=\"domain\" autocomplete=\"off\" spellcheck=\"false\" placeholder=\"example.com\" value=\"{}\"></label><label>DKIM selectors (optional, comma separated)<input type=\"text\" name=\"selectors\" autocomplete=\"off\" spellcheck=\"false\" placeholder=\"leave empty to try the common ones: default, google, selector1...\"></label><button class=\"primary\" type=\"submit\">Check this domain (uses the internet)</button></form></div>",
        csrf_field(csrf),
        esc(last.map_or("", |r| r.domain.as_str()))
    ));
    if let Some(r) = last {
        let bad = r.checks.iter().filter(|c| c.status == "fail").count();
        let warn = r.checks.iter().filter(|c| c.status == "warn").count();
        b.push_str(&format!(
            "<div class=\"card\"><h2>{}</h2><p class=\"sub\">{bad} to fix, {warn} to look at.</p>",
            esc(&r.domain)
        ));
        for c in &r.checks {
            let cls = match c.status.as_str() {
                "pass" => "ok",
                "warn" | "info" => "warn",
                _ => "bad",
            };
            b.push_str(&format!(
                "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\">{} <span class=\"st {cls}\">{}</span></div><p class=\"sub\">{}</p>",
                esc(&c.title),
                esc(&c.status),
                esc(&c.detail)
            ));
            if !c.evidence.is_empty() {
                b.push_str(&format!(
                    "<pre class=\"plan\">{}</pre>",
                    esc(&c.evidence.join("\n"))
                ));
            }
            b.push_str("</div></div>");
        }
        for n in &r.notes {
            b.push_str(&format!("<p class=\"sub\">{}</p>", esc(n)));
        }
        b.push_str("</div>");
    }
    layout("Domain check", "/domain", &b, shell)
}

/// Containers: root users, host mounts and image flaws.
#[must_use]
pub fn containers_page(
    last: Option<&crate::containerscan::Report>,
    now: u64,
    csrf: &str,
    shell: &Shell,
) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Containers <small>root users, host folders and image flaws</small></h1></div>",
    );
    b.push_str("<p class=\"sub wide\">Guard asks Docker to describe your containers and points out the ones that run as root or mount a sensitive folder of the server (/, /etc, /root, the Docker socket and others). The image scan looks up known flaws in the packages inside each image. It never starts an image: it copies out the package list from a stopped copy and sends only package names and versions to osv.dev, so it is a separate button, needs the internet and is refused when offline mode is on. Guard changes no container.</p>");
    b.push_str("<div class=\"card\"><div class=\"row\">");
    b.push_str(&button_form(
        "/containers/check",
        csrf,
        &[],
        "Check containers",
        "primary",
    ));
    b.push_str(&button_form(
        "/containers/scan",
        csrf,
        &[],
        "Scan images for known flaws (uses the internet)",
        "ghost",
    ));
    b.push_str("</div></div>");
    let Some(r) = last else {
        b.push_str("<div class=\"card\"><p class=\"sub\">Not looked yet.</p></div>");
        return layout("Containers", "/containers", &b, shell);
    };
    for n in &r.notes {
        b.push_str(&format!("<p class=\"sub\">{}</p>", esc(n)));
    }
    let bad = r.containers.iter().filter(|c| !c.issues.is_empty()).count();
    b.push_str(&format!(
        "<div class=\"card\"><h2>{} container(s), {} with something to look at</h2><p class=\"sub\">Looked {}.</p>",
        r.containers.len(),
        bad,
        crate::changes::age_words(now.saturating_sub(r.time))
    ));
    for c in &r.containers {
        b.push_str(&format!(
            "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\">{} <small>{} {}</small></div>",
            esc(&c.name),
            esc(&c.image),
            if c.running { "running" } else { "stopped" }
        ));
        if c.issues.is_empty() {
            b.push_str("<p class=\"sub\">Nothing found.</p>");
        }
        for i in &c.issues {
            let cls = match i.severity.as_str() {
                "high" => "bad",
                "medium" => "warn",
                _ => "ok",
            };
            b.push_str(&format!(
                "<p><span class=\"st {cls}\">{}</span> <b>{}</b></p><p class=\"sub\">{}</p><pre class=\"plan\">{}</pre>",
                esc(&i.severity),
                esc(&i.title),
                esc(&i.why),
                esc(&i.evidence)
            ));
        }
        b.push_str("</div></div>");
    }
    b.push_str("</div>");
    if r.images_scanned {
        b.push_str("<div class=\"card\"><h2>Images</h2>");
        for i in &r.images {
            if i.status != "scanned" {
                b.push_str(&format!(
                    "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\">{} <span class=\"st warn\">not scanned</span></div><p class=\"sub\">{}</p></div></div>",
                    esc(&i.image),
                    esc(&i.reason)
                ));
                continue;
            }
            b.push_str(&format!(
                "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\">{} <small>{} packages, {}</small></div><p class=\"sub\">{} critical, {} high, {} medium, {} low, {} unrated. {} have a fixed version: pull a newer image or rebuild it.</p><pre class=\"plan\">{}</pre></div></div>",
                esc(&i.image),
                i.packages,
                esc(&i.ecosystem),
                i.critical,
                i.high,
                i.medium,
                i.low,
                i.unrated,
                i.fixable,
                esc(&i.worst.join("\n"))
            ));
        }
        b.push_str("</div>");
    }
    layout("Containers", "/containers", &b, shell)
}

/// Profiles: pick the kind of server, see which controls pass and what to do about each failure.
#[must_use]
pub fn compliance_page(
    result: Option<&crate::compliance::Result>,
    csrf: &str,
    shell: &Shell,
) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Profiles <small>what a server like yours should have</small></h1></div>",
    );
    b.push_str("<p class=\"sub wide\">Pick the kind of server you run. Guard checks it against that profile and lists what passes, what fails and what to do. The profiles are Guard's own selection of checks. The baseline is inspired by common benchmark ideas but it is not the CIS Benchmark, and a good result is not a CIS compliance claim or a certificate. A control Guard could not check is shown as not checked, never as passed. It only reads.</p>");
    b.push_str("<div class=\"card\"><h2>Choose a profile</h2>");
    for p in crate::compliance::PROFILES {
        b.push_str(&format!(
            "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\">{}</div><p class=\"sub\">{}</p></div>{}</div>",
            esc(p.name),
            esc(p.about),
            button_form("/compliance/run", csrf, &[("profile", p.id)], "Check this profile", "small")
        ));
    }
    b.push_str("</div>");
    if let Some(r) = result {
        b.push_str(&format!(
            "<div class=\"card\"><h2>{}</h2><p class=\"sub\">{} pass, {} fail, {} not checked. Not a CIS certification.</p>",
            esc(&r.name),
            r.passed,
            r.failed,
            r.not_checked
        ));
        let fails: Vec<_> = r.controls.iter().filter(|c| c.status == "fail").collect();
        if !fails.is_empty() {
            b.push_str("<h3>Remediation plan</h3><ol>");
            for c in &fails {
                b.push_str(&format!(
                    "<li><b>{}</b>: {}</li>",
                    esc(&c.title),
                    esc(&c.fix)
                ));
            }
            b.push_str("</ol><p class=\"sub\">Fixes that change SSH or the firewall can lock you out. Plan first, then apply from a second login.</p>");
        }
        for c in &r.controls {
            let cls = match c.status.as_str() {
                "pass" => "ok",
                "fail" => "bad",
                _ => "warn",
            };
            b.push_str(&format!(
                "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\"><code>{}</code> {} <span class=\"st {cls}\">{}</span></div>{}</div></div>",
                esc(&c.id),
                esc(&c.title),
                esc(&c.status),
                if c.status == "pass" { String::new() } else { format!("<p class=\"sub\">{}</p>", esc(&c.why)) }
            ));
        }
        b.push_str("</div>");
    }
    layout("Profiles", "/compliance", &b, shell)
}

/// Activity: odd programs and connections, each with its evidence.
#[must_use]
pub fn activity_page(
    last: Option<&crate::anomaly::Report>,
    now: u64,
    csrf: &str,
    shell: &Shell,
) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Activity <small>what is running and connected right now</small></h1></div>",
    );
    b.push_str("<p class=\"sub wide\">Guard reads the list of running programs and network connections and points out what looks wrong: programs started from /tmp or memory only, a web server that started a shell, a shell wired to a network connection, mining software, and scripts connecting out to unusual ports. Every finding shows its evidence. A finding is a reason to look, not proof, and Guard stops nothing. To get a message when something new shows up, tick it under Settings.</p>");
    b.push_str("<div class=\"card\"><div class=\"row\">");
    b.push_str(&button_form(
        "/activity/scan",
        csrf,
        &[],
        "Look now",
        "primary",
    ));
    b.push_str("</div></div>");
    match last {
        None => b.push_str("<div class=\"card\"><p class=\"sub\">Not looked yet.</p></div>"),
        Some(r) if r.detections.is_empty() => b.push_str(&format!(
            "<div class=\"card\"><h2>Nothing unusual</h2><p class=\"sub\">{} programs and {} connections looked at {}.</p></div>",
            r.processes,
            r.connections,
            crate::changes::age_words(now.saturating_sub(r.time))
        )),
        Some(r) => {
            b.push_str(&format!(
                "<div class=\"card\"><h2>{} unusual thing(s)</h2><p class=\"sub\">{} programs and {} connections looked at {}.</p>",
                r.detections.len(),
                r.processes,
                r.connections,
                crate::changes::age_words(now.saturating_sub(r.time))
            ));
            for d in &r.detections {
                let cls = match d.severity.as_str() {
                    "high" => "bad",
                    "medium" => "warn",
                    _ => "ok",
                };
                b.push_str(&format!(
                    "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\">{} <span class=\"st {cls}\">{}</span></div><p class=\"sub\">{}</p><details open><summary>Evidence</summary><pre class=\"plan\">{}</pre></details></div></div>",
                    esc(&d.title),
                    esc(&d.severity),
                    esc(&d.why),
                    esc(&d.evidence.join("\n"))
                ));
            }
            b.push_str("</div>");
        }
    }
    layout("Activity", "/activity", &b, shell)
}

/// Reports: daily and weekly summaries, shown here and sent through the chosen alert channel.
#[must_use]
pub fn reports_page(
    daily_on: bool,
    weekly_on: bool,
    channel: &str,
    shown: Option<(&str, &str)>,
    csrf: &str,
    shell: &Shell,
) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Reports <small>a short summary, daily or weekly</small></h1></div>",
    );
    b.push_str("<p class=\"sub wide\">A report says what changed since the last one: the score, new and fixed problems, new or closed open ports, new known flaws, changed watched files and failed SSH logins. It goes to the alert channel you chose in Settings, only when you turn it on there. Nothing leaves the server otherwise.</p>");
    let state = |on: bool| if on { "on" } else { "off" };
    b.push_str(&format!(
        "<div class=\"card\"><h2>Schedule</h2><p class=\"sub\">Daily report: <b>{}</b>. Weekly report: <b>{}</b>. Alert channel: <b>{}</b>. Turn them on under <a class=\"link\" href=\"/settings\">Settings</a> by ticking the daily or weekly report. The watcher (Settings, background watch) must be running.</p></div>",
        state(daily_on),
        state(weekly_on),
        if channel == "none" { "none chosen".to_owned() } else { esc(channel) }
    ));
    if let Some((title, text)) = shown {
        b.push_str(&format!(
            "<div class=\"card\"><h2>{}</h2><pre class=\"plan\">{}</pre></div>",
            esc(title),
            esc(text)
        ));
    }
    b.push_str("<div class=\"card\"><h2>Look at one now</h2><p class=\"sub\">Showing a report changes nothing and does not count as sent. Sending one now goes to your alert channel and starts the next comparison from now.</p><div class=\"row\">");
    for (k, label) in [("daily", "daily"), ("weekly", "weekly")] {
        b.push_str(&button_form(
            "/reports/preview",
            csrf,
            &[("kind", k)],
            &format!("Show the {label} report"),
            "small",
        ));
    }
    for (k, label) in [("daily", "daily"), ("weekly", "weekly")] {
        b.push_str(&button_form(
            "/reports/send",
            csrf,
            &[("kind", k)],
            &format!("Send the {label} report now"),
            "ghost small",
        ));
    }
    b.push_str("</div></div>");
    layout("Reports", "/reports", &b, shell)
}

/// Incident: save the evidence first, then download one report.
#[must_use]
pub fn incident_page(list: &[String], note: Option<&str>, csrf: &str, shell: &Shell) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Incident <small>save the evidence, then decide</small></h1></div>",
    );
    b.push_str("<p class=\"sub wide\">If you think someone got in, save the evidence before you fix, lock or reboot anything. Guard writes a private copy of the login logs, who is connected over SSH, failed logins per address, running programs, network connections, keys and the files changed in the last seven days. Saving changes nothing on the server. When you press Lock the server on the Emergency page, Guard saves this first by itself. Then download one report and copy it to another computer.</p>");
    if let Some(n) = note {
        b.push_str(&format!("<div class=\"card\"><p>{}</p></div>", esc(n)));
    }
    b.push_str("<div class=\"card\"><h2>Save the evidence now</h2><div class=\"row\">");
    b.push_str(&button_form(
        "/incident/save",
        csrf,
        &[],
        "Save evidence now",
        "primary",
    ));
    b.push_str("<a class=\"btn ghost\" href=\"/emergency\">Emergency page</a></div></div>");
    b.push_str("<div class=\"card\"><h2>Saved evidence</h2>");
    if list.is_empty() {
        b.push_str("<p class=\"sub\">Nothing saved yet.</p>");
    }
    for id in list.iter().take(30) {
        b.push_str(&format!(
            "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\">{} <a class=\"btn ghost small\" href=\"/incident/report?id={id}\">Download the report</a> <a class=\"btn ghost small\" href=\"/incident/view?id={id}\">Read it here</a></div></div></div>",
            esc(id)
        ));
    }
    b.push_str("<p class=\"sub\">The files stay on this server in /var/lib/guard/evidence, readable only by root. The report is plain text; things written by an attacker are shown as text, never run.</p></div>");
    layout("Incident", "/incident", &b, shell)
}

/// File watch: choose what to watch, look now, read the changes with before and after.
#[must_use]
pub fn fim_page(
    status: Option<&(Vec<String>, u64, usize)>,
    last: Option<&crate::fim::Report>,
    note: Option<&str>,
    csrf: &str,
    now: u64,
    shell: &Shell,
) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>File watch <small>know when an important file changes</small></h1></div>",
    );
    b.push_str("<p class=\"sub wide\">Guard remembers a fingerprint of the files that matter and tells you what is different later: new or removed files, changed content, permissions and owners, with a before and after view for text files. If someone adds an SSH key, edits a service or drops a file in your web folder, this is where you see it. It only reads; it changes none of the watched files. Files that probably hold secrets (keys, passwords) are fingerprinted but never copied. Turn on the alert under Settings.</p>");
    if let Some(n) = note {
        b.push_str(&format!("<div class=\"card\"><p>{}</p></div>", esc(n)));
    }
    let Some((sets, time, files)) = status else {
        b.push_str("<div class=\"card\"><h2>Start watching</h2><form method=\"post\" action=\"/fim/start\">");
        b.push_str(&csrf_field(csrf));
        for (id, label, _) in crate::fim::SETS {
            b.push_str(&format!(
                "<label class=\"check\"><input type=\"checkbox\" name=\"set\" value=\"{id}\"{}> {}</label><br>",
                if *id == "web" { "" } else { " checked" },
                esc(label)
            ));
        }
        b.push_str("<p class=\"sub\">Starting takes the first record: what is on the server now becomes the normal state. Do this when you believe the server is in a good state.</p><button class=\"btn primary\" type=\"submit\">Start watching</button></form></div>");
        return layout("File watch", "/fim", &b, shell);
    };
    let names: Vec<&str> = crate::fim::SETS
        .iter()
        .filter(|(i, _, _)| sets.iter().any(|s| s == i))
        .map(|(_, l, _)| *l)
        .collect();
    b.push_str(&format!(
        "<div class=\"card\"><h2>Watching {files} files</h2><p class=\"sub\">{}. The normal state was recorded {}.</p><div class=\"row\">{}{}{}</div></div>",
        esc(&names.join(", ")),
        crate::changes::age_words(now.saturating_sub(*time)),
        button_form("/fim/check", csrf, &[], "Check now", "primary small"),
        button_form("/fim/accept", csrf, &[], "Accept everything as normal", "ghost small"),
        button_form("/fim/stop", csrf, &[], "Stop watching", "ghost small"),
    ));
    if let Some(r) = last {
        let ago = crate::changes::age_words(now.saturating_sub(r.time));
        if r.changes.is_empty() {
            b.push_str(&format!("<div class=\"card\"><h2>Nothing changed</h2><p class=\"sub\">{} files looked at {ago}.</p></div>", r.checked));
        } else {
            b.push_str(&format!("<div class=\"card\"><h2>{} changes since the normal state</h2><p class=\"sub\">Looked {ago}. If you made these changes, press Accept. If you did not, treat the server as possibly broken into.</p>", r.changes.len()));
            for c in r.changes.iter().take(200) {
                let (cls, word) = match c.what.as_str() {
                    "added" => ("warn", "new"),
                    "removed" => ("warn", "removed"),
                    "content" => ("bad", "content"),
                    "mode" => ("warn", "permissions"),
                    "owner" => ("warn", "owner"),
                    _ => ("warn", "type"),
                };
                b.push_str(&format!(
                    "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\"><code>{}</code> <span class=\"st {cls}\">{word}</span></div>",
                    esc(&c.path)
                ));
                let m = |x: &Option<crate::fim::Meta>| {
                    x.as_ref().map_or("none".to_owned(), |m| {
                        format!(
                            "{:o}, owner {}:{}, {} bytes, {}",
                            m.mode,
                            m.uid,
                            m.gid,
                            m.size,
                            m.sha.chars().take(12).collect::<String>()
                        )
                    })
                };
                b.push_str(&format!(
                    "<details><summary>Before and after</summary><p class=\"sub\">Before: {}<br>Now: {}</p>",
                    esc(&m(&c.before)),
                    esc(&m(&c.after))
                ));
                if let Some(d) = &c.diff {
                    b.push_str(&format!("<pre class=\"plan\">{}</pre>", esc(d)));
                } else if c.what == "content" {
                    b.push_str("<p class=\"sub\">The text of this file is not shown (it may hold secrets, or it is not plain text, or it is large).</p>");
                }
                b.push_str("</details></div></div>");
            }
            b.push_str("</div>");
        }
        for n in &r.notes {
            b.push_str(&format!("<p class=\"sub\">{}</p>", esc(n)));
        }
    }
    layout("File watch", "/fim", &b, shell)
}

/// Known flaws in installed packages: the last result, and a button to look again.
#[must_use]
pub fn cves_page(
    last: Option<&crate::cves::Report>,
    hist: &[crate::cveupdate::Run],
    csrf: &str,
    shell: &Shell,
) -> String {
    cves_page_view(last, hist, &CveView::default(), csrf, shell)
}

/// What the Known flaws list shows: a filter and a page.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CveView {
    /// `""` (all), `update`, `repo` or `none`.
    pub fix: String,
    /// `""` (all), `critical`, `high`, `medium`, `low` or `unrated`.
    pub sev: String,
    pub q: String,
    /// 1-based.
    pub page: usize,
}

const CVE_PAGE: usize = 50;

/// The flaws that match the view, updates first and then worst first.
#[must_use]
pub fn cve_rows<'a>(r: &'a crate::cves::Report, v: &CveView) -> Vec<&'a crate::cves::Flaw> {
    let q = v.q.to_ascii_lowercase();
    let rank = |p: &str| match p {
        "update" => 0,
        "repo" => 1,
        _ => 2,
    };
    let mut rows: Vec<&crate::cves::Flaw> = r
        .flaws
        .iter()
        .filter(|f| v.fix.is_empty() || f.patch == v.fix)
        .filter(|f| v.sev.is_empty() || f.rating == v.sev)
        .filter(|f| {
            q.is_empty()
                || f.package.to_ascii_lowercase().contains(&q)
                || f.cve.to_ascii_lowercase().contains(&q)
        })
        .collect();
    rows.sort_by(|a, b| {
        rank(&a.patch).cmp(&rank(&b.patch)).then_with(|| {
            b.score
                .unwrap_or(-1.0)
                .partial_cmp(&a.score.unwrap_or(-1.0))
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    });
    rows
}

/// The Known flaws page with a chosen filter and page.
#[must_use]
pub fn cves_page_view(
    last: Option<&crate::cves::Report>,
    hist: &[crate::cveupdate::Run],
    view: &CveView,
    csrf: &str,
    shell: &Shell,
) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Known flaws <small>in the packages installed here</small></h1></div>",
    );
    b.push_str("<p class=\"sub wide\">Guard asks the public advisory service osv.dev, which republishes the Debian security tracker and the Ubuntu security notices, whether any package installed on this server has a known flaw (a CVE). Only package names and versions are sent, never anything else. It changes nothing: it shows how bad each flaw is, the version that fixes it, whether your repositories already offer that fix, and whether you would need a reboot. It cannot run in offline mode.</p>");
    b.push_str(&format!(
        "<div class=\"card\"><div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\">Look for known flaws now</div><p class=\"sub\">Takes up to a few minutes. <b>Sends the names and versions of your installed packages to osv.dev</b>, nothing else. Needs a connection.</p></div><div class=\"fact\">{}</div></div></div>",
        button_form("/cves/scan", csrf, &[], "Look now (uses the internet)", "primary small")
    ));
    let Some(r) = last else {
        b.push_str(
            "<div class=\"card\"><p class=\"sub\">No result yet. Press the button.</p></div>",
        );
        return layout("Known flaws", "/cves", &b, shell);
    };
    let count = |k: &str| r.flaws.iter().filter(|f| f.rating == k).count();
    let fixable = r.flaws.iter().filter(|f| f.patch == "update").count();
    if hist.iter().any(|h| h.time > r.scanned) {
        b.push_str("<div class=\"card\"><p class=\"sub\"><b>These results are from before the last update or undo.</b> Press Look now to see what is left.</p></div>");
    }
    b.push_str(&format!(
        "<div class=\"card\"><h2>{} known flaws in {} packages</h2><p class=\"sub\">{} critical, {} high, {} medium, {} low, {} not rated. {} can be fixed by an update your server already offers.{}</p></div>",
        r.flaws.len(), r.checked, count("critical"), count("high"), count("medium"), count("low"), count("unrated"), fixable,
        if r.reboot_pending { " This server is already waiting for a reboot." } else { "" }
    ));
    if fixable > 0 {
        b.push_str(&format!(
            "<div class=\"card\"><div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\">Fix {fixable} of them with updates</div><p class=\"sub\">Guard shows exactly which packages would change before anything is installed. Only the packages that fix a listed flaw are touched, nothing is removed, and the old versions are saved so you can undo.</p></div><div class=\"fact\">{}</div></div></div>",
            button_form("/cves/update/plan", csrf, &[], "Plan the updates", "primary small")
        ));
    }
    if let Some(h) = hist.iter().find(|h| !h.undone) {
        b.push_str(&format!(
            "<div class=\"card\"><div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\">Last update: {} packages {}</div><p class=\"sub\">Undo puts them back to the versions they had before, if your repositories still carry those versions.</p></div><div class=\"fact\">{}</div></div></div>",
            h.changes.len(),
            if h.applied { "updated" } else { "(did not finish)" },
            button_form("/cves/update/undo", csrf, &[], "Undo the update", "ghost small")
        ));
    }
    if !r.flaws.is_empty() {
        let rows = cve_rows(r, view);
        let pages = rows.len().div_ceil(CVE_PAGE).max(1);
        let page = view.page.clamp(1, pages);
        let opt = |cur: &str, v: &str, l: &str| {
            format!(
                "<option value=\"{v}\"{}>{l}</option>",
                if cur == v { " selected" } else { "" }
            )
        };
        b.push_str(&format!(
            "<div class=\"card\"><h2>The flaws</h2><form method=\"get\" action=\"/cves\" class=\"row\"><label>Fix<select name=\"fix\">{}{}{}{}</select></label><label>How bad<select name=\"sev\">{}{}{}{}{}{}</select></label><label>Package or CVE<input type=\"text\" name=\"q\" value=\"{}\" autocomplete=\"off\" placeholder=\"openssl\"></label><button class=\"ghost small\" type=\"submit\">Show</button></form>",
            opt(&view.fix, "", "All"),
            opt(&view.fix, "update", "An update fixes it"),
            opt(&view.fix, "repo", "Fixed upstream, not offered yet"),
            opt(&view.fix, "none", "No fix yet"),
            opt(&view.sev, "", "All"),
            opt(&view.sev, "critical", "Critical"),
            opt(&view.sev, "high", "High"),
            opt(&view.sev, "medium", "Medium"),
            opt(&view.sev, "low", "Low"),
            opt(&view.sev, "unrated", "Not rated"),
            esc(&view.q)
        ));
        b.push_str(&format!(
            "<p class=\"sub\">{} flaw(s) match. Flaws an update fixes come first, then the worst. Page {page} of {pages}.</p>",
            rows.len()
        ));
        for f in rows.iter().skip((page - 1) * CVE_PAGE).take(CVE_PAGE) {
            let (cls, word) = match f.rating.as_str() {
                "critical" | "high" => ("bad", f.rating.as_str()),
                "medium" => ("warn", "medium"),
                "low" => ("", "low"),
                _ => ("", "not rated"),
            };
            let fix = match (f.patch.as_str(), &f.fixed) {
                ("update", Some(v)) => format!(
                    "Fixed in {}. Update available{}.",
                    esc(v),
                    if f.reboot {
                        ", then reboot the server (a reboot is needed for this one)"
                    } else {
                        ", then restart the service"
                    }
                ),
                ("repo", Some(v)) => format!(
                    "Fixed in {}, but your repositories do not offer it yet. Run apt update.",
                    esc(v)
                ),
                _ => "No fix has been published yet.".to_owned(),
            };
            b.push_str(&format!(
                "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\"><code>{}</code> {} {} <span class=\"st {cls}\">{}</span></div><p class=\"sub\">Installed {}. {}</p></div></div>",
                esc(&f.cve), esc(&f.package), f.score.map_or(String::new(), |s| format!("({s:.1})")), word, esc(&f.installed), fix
            ));
        }
        let link = |p: usize, label: &str| {
            format!(
                "<a class=\"btn ghost small\" href=\"/cves?fix={}&amp;sev={}&amp;q={}&amp;page={p}\">{label}</a> ",
                esc(&view.fix),
                esc(&view.sev),
                esc(&url_encode(&view.q))
            )
        };
        b.push_str("<div class=\"row\">");
        if page > 1 {
            b.push_str(&link(page - 1, "Previous"));
        }
        if page < pages {
            b.push_str(&link(page + 1, "Next"));
        }
        b.push_str("</div></div>");
    }
    for n in &r.notes {
        b.push_str(&format!("<p class=\"sub\">{}</p>", esc(n)));
    }
    layout("Known flaws", "/cves", &b, shell)
}

/// The plan for fixing known flaws with updates, to read before pressing Apply.
#[must_use]
pub fn cves_update_review(plan: &str, hash: &str, csrf: &str, shell: &Shell) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Review the updates <small>nothing has been installed yet</small></h1></div>",
    );
    b.push_str(&format!(
        "<div class=\"card\"><h2>Exactly what will change</h2><pre class=\"plan\">{}</pre></div>",
        esc(plan)
    ));
    b.push_str("<div class=\"row\">");
    b.push_str(&button_form(
        "/cves/update/apply",
        csrf,
        &[("hash", hash)],
        "Install these updates",
        "primary",
    ));
    b.push_str("<a class=\"btn ghost\" href=\"/cves\">Cancel</a></div>");
    layout("Known flaws", "/cves", &b, shell)
}

/// Website check: pick one of this server's own sites, then read the result in plain words.
#[must_use]
pub fn sitecheck_page(list: &str, csrf: &str, shell: &Shell) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Website check <small>the sites this server hosts</small></h1></div>",
    );
    b.push_str("<p class=\"sub wide\">Guard reads the site names from this server's own web setup (Caddy, nginx, Apache) and looks at each one from the inside: certificate, security headers, cookies, redirects, what the site gives away, speed and open ports. It only checks names on this list, it talks to this server only, and nothing is sent to anyone else. Only the line about where the name points asks a DNS server, and it is skipped in offline mode. Idea from the open-source web-check project.</p>");
    let sites: Vec<&str> = list
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if sites.is_empty() {
        b.push_str("<div class=\"card\"><h2>No sites found</h2><p class=\"sub\">Guard found no website names in the Caddy, nginx or Apache setup on this server. Add one on the Easy HTTPS page, or in your web server's setup, and come back.</p></div>");
    } else {
        b.push_str("<div class=\"card\"><h2>Your sites</h2>");
        for s in sites {
            b.push_str(&format!(
                "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\"><code>{}</code></div></div><div class=\"fact\">{}</div></div>",
                esc(s),
                button_form("/sitecheck/run", csrf, &[("site", s)], "Check this site", "primary small")
            ));
        }
        b.push_str("</div>");
    }
    layout("Website check", "/sitecheck", &b, shell)
}

/// Website check result for one site.
#[must_use]
pub fn sitecheck_result(r: &crate::sitecheck::Report, shell: &Shell) -> String {
    let problems = r.items.iter().filter(|i| i.state == "problem").count();
    let mut b = format!(
        "<div class=\"top\"><h1>{} <small>{}</small></h1></div>",
        esc(&r.site),
        if problems == 0 {
            "nothing to fix".to_owned()
        } else {
            format!("{problems} thing(s) to look at")
        }
    );
    for label in ["Must", "Optional", "Advanced"] {
        let rows: Vec<_> = r.items.iter().filter(|i| i.label == label).collect();
        if rows.is_empty() {
            continue;
        }
        b.push_str(&format!("<div class=\"card\"><h2>{label}</h2>"));
        for i in rows {
            let (cls, word) = match i.state.as_str() {
                "ok" => ("ok", "Good"),
                "problem" => ("bad", "Fix"),
                "unknown" => ("warn", "Not checked"),
                _ => ("", "Note"),
            };
            b.push_str(&format!(
                "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\">{} <span class=\"st {cls}\">{word}</span></div>{}</div></div>",
                esc(&i.title),
                if i.detail.is_empty() {
                    String::new()
                } else {
                    format!("<p class=\"sub\">{}</p>", esc(&i.detail))
                }
            ));
        }
        b.push_str("</div>");
    }
    b.push_str("<p><a class=\"btn ghost\" href=\"/sitecheck\">Back to the list</a></p>");
    layout("Website check", "/sitecheck", &b, shell)
}

/// Leaked-key scan: pick folders, run, read what was found (never the key itself).
#[must_use]
pub fn leakscan_page(list: &str, installed: bool, csrf: &str, shell: &Shell) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Leaked-key scan <small>find passwords and keys left in files</small></h1></div>",
    );
    b.push_str("<p class=\"sub wide\">This page runs <a href=\"https://github.com/trufflesecurity/trufflehog\" rel=\"noopener\">TruffleHog</a> by Truffle Security, a separate program under the AGPL-3.0 licence that Guard runs and does not include. It looks inside the folder you pick for things that look like keys and passwords. Guard shows the kind of key, the file and the line, and never the key itself.</p>");
    if !installed {
        b.push_str("<div class=\"card\"><h2>Not added yet</h2><p class=\"sub\">Adding it downloads one checked release (about 37 MB) from the TruffleHog project on GitHub. You see the exact steps first.</p>");
        b.push_str(&button_form(
            "/addon/plan",
            csrf,
            &[("id", "trufflehog"), ("action", "install")],
            "Add Leaked-key scan",
            "primary",
        ));
        b.push_str("</div>");
        return layout("Leaked-key scan", "/addons", &b, shell);
    }
    let dirs: Vec<&str> = list
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    b.push_str(
        "<div class=\"card\"><h2>Scan a folder</h2><form method=\"post\" action=\"/leakscan/run\">",
    );
    b.push_str(&csrf_field(csrf));
    b.push_str("<div class=\"stack\"><label>Folder<select name=\"dir\">");
    for d in dirs {
        b.push_str(&format!("<option value=\"{0}\">{0}</option>", esc(d)));
    }
    b.push_str("</select></label>\
<label><input type=\"checkbox\" name=\"git\" value=\"1\"> Scan the folder as a git repository (looks through its saved history too)</label>\
<label><input type=\"checkbox\" name=\"root\" value=\"1\"> Also read files that only their owner can read (runs the scan as root, still with no network)</label>\
<label><input type=\"checkbox\" name=\"verify\" value=\"1\"> Check whether found keys still work. <b>Warning:</b> this sends each key it finds to the company it belongs to, so that company learns the key leaked. Off unless you tick it. Not available in offline mode.</label></div>\
<button class=\"btn primary\" type=\"submit\">Scan</button></form><p class=\"sub\">A scan can take a few minutes on a big folder. By default it runs as an unprivileged user with no network, so no key can leave this server.</p></div>");
    layout("Leaked-key scan", "/addons", &b, shell)
}

/// Leaked-key scan result.
#[must_use]
pub fn leakscan_result(r: &crate::leakscan::Scan, csrf: &str, shell: &Shell) -> String {
    let mut b = format!(
        "<div class=\"top\"><h1>Leaked-key scan <small>{}</small></h1></div>",
        esc(&r.folder)
    );
    if r.found.is_empty() {
        b.push_str("<div class=\"card\"><h2>Nothing found</h2><p class=\"sub\">TruffleHog saw nothing that looks like a key or a password in this folder. That is not a guarantee: it only knows the kinds of key it has patterns for.</p></div>");
    } else {
        b.push_str(&format!(
            "<div class=\"card\"><h2>{} possible key(s) found</h2><p class=\"sub\">Treat each as leaked: change the key at its provider, then remove it from the file. Moving the file does not help once it has been seen.</p>",
            r.found.len()
        ));
        for f in &r.found {
            b.push_str(&format!(
                "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\">{} key</div><p class=\"sub\"><code>{}</code>{}</p></div></div>",
                esc(&f.detector),
                esc(&f.file),
                if f.line > 0 { format!(", line {}", f.line) } else { String::new() }
            ));
        }
        b.push_str("<p class=\"sub\">Meanwhile, make the files unreadable to other users:</p>");
        b.push_str(&button_form(
            "/secrets/plan",
            csrf,
            &[],
            "Review the permission fix",
            "primary small",
        ));
        b.push_str("</div>");
    }
    b.push_str("<div class=\"card\"><h2>What was done</h2>");
    for n in &r.notes {
        b.push_str(&format!("<p class=\"sub\">{}</p>", esc(n)));
    }
    b.push_str("</div><p><a class=\"btn ghost\" href=\"/leakscan\">Scan another folder</a></p>");
    layout("Leaked-key scan", "/addons", &b, shell)
}

/// Hide SSH behind a private network: where things stand, then the two steps.
#[must_use]
pub fn private_page(status: &str, csrf: &str, shell: &Shell) -> String {
    let st: crate::private::Status = serde_json::from_str(status.trim()).unwrap_or_default();
    let mut b = String::from(
        "<div class=\"top\"><h1>Private SSH <small>hide SSH from the internet</small></h1></div>\
<p class=\"sub wide\">Today anyone on the internet can knock on your SSH door. This page moves that door onto a private network that only your own devices can join (WireGuard, or Tailscale). It is done in <b>two steps</b> so you cannot lock yourself out: step 1 builds the private network and closes nothing; step 2 closes public SSH, and only if you are logged in through the private network at that moment. Step 2 then waits 5 minutes for you to prove it works by logging in <b>again</b> through the private network. If you do not, Guard puts everything back by itself.</p>",
    );
    // Where things stand.
    let mut now = String::new();
    if !st.ssh_only_via.is_empty() {
        now.push_str(&format!("<p><span class=\"badge rec\">Done</span> SSH can only be reached through <code>{}</code>. Public SSH is closed.</p><p class=\"sub\">To go back, run <code>sudo guard undo --last</code> from a login through the private network, or from your hosting provider's web console. Guard keeps a backup of every file it changed.</p>", esc(&st.ssh_only_via)));
    } else if st.wireguard_up || st.tailscale_up {
        now.push_str("<p><span class=\"badge unk\">Step 1 done</span> The private network is up, but public SSH is still open. Do step 2 to close it.</p>");
    } else {
        now.push_str("<p><span class=\"badge unk\">Not started</span> SSH is reachable from the internet.</p>");
    }
    if st.wireguard_up {
        now.push_str(&format!("<p class=\"sub\">WireGuard <code>wg0</code> is up at <code>{}</code> with {} device(s).</p>", esc(&st.wireguard_address), st.wireguard_peers));
    }
    if st.tailscale_up {
        now.push_str("<p class=\"sub\">Tailscale <code>tailscale0</code> is up.</p>");
    }
    b.push_str(&format!(
        "<div class=\"card\"><h2>Where you are</h2>{now}</div>"
    ));
    if !st.ssh_only_via.is_empty() {
        return layout("Private SSH", "/access", &b, shell);
    }
    // Step 1.
    b.push_str("<div class=\"card\"><h2>Step 1: set up the private network</h2>");
    b.push_str("<p class=\"sub\">Installs WireGuard on this server if it is missing (it downloads from your system's normal software sources, so it is not possible in offline mode). Nothing is closed.</p>");
    b.push_str("<h4>WireGuard</h4><p class=\"sub\">On your laptop or phone, make a key pair in the WireGuard app (or run <code>wg genkey | tee private.key | wg pubkey</code>). Paste the <b>public</b> key here. The private key never leaves your device and Guard never asks for it.</p><form method=\"post\" action=\"/private/plan\">");
    b.push_str(&csrf_field(csrf));
    b.push_str("<input type=\"hidden\" name=\"kind\" value=\"wg\"><div class=\"stack\"><label>Name of the device<input type=\"text\" name=\"name\" value=\"laptop\" maxlength=\"20\" required></label><label>Its public key<input type=\"text\" name=\"key\" placeholder=\"44 characters ending in =\" maxlength=\"44\" required></label><label>Device number (2 to 254, the last part of its private address)<input type=\"number\" name=\"host\" value=\"2\" min=\"2\" max=\"254\" required></label></div><button class=\"btn primary\" type=\"submit\">Review step 1</button></form>");
    b.push_str("<h4>Tailscale</h4>");
    if st.tailscale_key_ready {
        b.push_str("<p class=\"sub\">An auth key is in place. Guard installs Tailscale from its official package source and joins this server to your network with that key.</p><form method=\"post\" action=\"/private/plan\">");
        b.push_str(&csrf_field(csrf));
        b.push_str("<input type=\"hidden\" name=\"kind\" value=\"ts\"><button class=\"btn primary\" type=\"submit\">Review step 1 with Tailscale</button></form>");
    } else {
        b.push_str(&format!("<p class=\"sub\">Make a one-time auth key in your Tailscale admin page, then save it on this server from a terminal, so it never passes through this web page: <code>sudo install -m 600 /dev/null {}</code> and then paste the key into that file. Reload this page after.</p>", esc(crate::private::TAILSCALE_KEY_FILE)));
    }
    b.push_str("</div>");
    if st.wireguard_up {
        b.push_str("<div class=\"card\"><h2>Your device's settings</h2><p class=\"sub\">Shows what to put in the WireGuard app on your device (its private key stays there).</p><form method=\"post\" action=\"/private/config\">");
        b.push_str(&csrf_field(csrf));
        b.push_str("<div class=\"stack\"><label>Name of the device<input type=\"text\" name=\"name\" value=\"laptop\" maxlength=\"20\" required></label></div><button class=\"btn ghost\" type=\"submit\">Show the settings</button></form></div>");
    }
    // Step 2.
    b.push_str("<div class=\"card\"><h2>Step 2: close public SSH</h2>");
    if !(st.wireguard_up || st.tailscale_up) {
        b.push_str("<p class=\"sub\">Do step 1 first.</p></div>");
        return layout("Private SSH", "/access", &b, shell);
    }
    b.push_str("<p class=\"warn-line\"><b>Read this first.</b> Step 2 only works if you are logged in to this server <b>through the private network right now</b>. Join the private network on your device, open a new SSH window to the server's private address, and open this page again from that window. If you are on the normal public address, Guard refuses and changes nothing.</p>\
<p class=\"sub\">Afterwards you have 5 minutes to open one more new SSH window through the private network and run <code>sudo guard confirm</code>. If you do not, public SSH is opened again by itself. Every file changed is backed up, and <code>sudo guard undo --last</code> restores it.</p>\
<p class=\"sub\">Closing SSH also turns on a firewall that blocks every port you do not list. Keep the ones your websites and services need:</p><form method=\"post\" action=\"/private/plan\">");
    b.push_str(&csrf_field(csrf));
    b.push_str("<input type=\"hidden\" name=\"kind\" value=\"via\"><div class=\"stack\">");
    if st.wireguard_up {
        b.push_str("<label><input type=\"radio\" name=\"iface\" value=\"wg0\" checked> Only through WireGuard (<code>wg0</code>)</label>");
    }
    if st.tailscale_up {
        b.push_str(&format!("<label><input type=\"radio\" name=\"iface\" value=\"tailscale0\"{}> Only through Tailscale (<code>tailscale0</code>)</label>", if st.wireguard_up { "" } else { " checked" }));
    }
    if st.open_ports.is_empty() {
        b.push_str("<p class=\"sub\">No other ports are open to the internet right now.</p>");
    }
    for p in &st.open_ports {
        let tcp = p.ends_with("/tcp");
        b.push_str(&format!("<label><input type=\"checkbox\" name=\"allow\" value=\"{0}\"{1}> Keep <code>{0}</code> open{2}</label>", esc(p), if tcp { " checked" } else { "" }, if tcp { "" } else { " (off unless you need it)" }));
    }
    b.push_str(
        "</div><button class=\"btn primary\" type=\"submit\">Review step 2</button></form></div>",
    );
    layout("Private SSH", "/access", &b, shell)
}

/// The exact plan for one step, and the button that applies it.
#[must_use]
pub fn private_review(args: &str, plan: &str, hash: &str, csrf: &str, shell: &Shell) -> String {
    let step2 = args.starts_with("via");
    let mut b = format!(
        "<div class=\"top\"><h1>Review {} <small>nothing has happened yet</small></h1></div>\
<div class=\"card\"><h2>Exactly what will change</h2><pre class=\"plan\">{}</pre></div>",
        if step2 { "step 2" } else { "step 1" },
        esc(plan)
    );
    if step2 {
        b.push_str(&rescue_box());
        b.push_str("<div class=\"card\"><p class=\"sub\">Remember: the new SSH window for <code>sudo guard confirm</code> must come through the private network, not the public address. A confirm from the public address is refused and the timer then undoes the change.</p></div>");
    }
    b.push_str("<div class=\"row\">");
    b.push_str(&button_form(
        "/private/apply",
        csrf,
        &[("args", args), ("hash", hash)],
        "Apply this step",
        "primary",
    ));
    b.push_str("<a class=\"btn ghost\" href=\"/private\">Cancel</a></div>");
    layout("Private SSH", "/access", &b, shell)
}

/// Easy HTTPS: the sites Guard set up, and a form to add one.
#[must_use]
pub fn https_page(list: &str, installed: bool, csrf: &str, shell: &Shell) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Easy HTTPS <small>your app on a real https address</small></h1></div>",
    );
    if !installed {
        b.push_str("<div class=\"card\"><p>Easy HTTPS is not installed yet.</p><a class=\"btn\" href=\"/addons\">Open Add-ons</a></div>");
        return layout("Easy HTTPS", "/addons", &b, shell);
    }
    b.push_str("<p class=\"sub wide\">Visitors reach your app through Caddy, which gets and renews the certificate. Before adding a name: it must point to this server in DNS, and the firewall must allow ports 80 and 443. The app itself keeps listening only on this server.</p>");
    b.push_str(
        "<div class=\"card\"><h2>Add a site</h2><form method=\"post\" action=\"/https/add\">",
    );
    b.push_str(&csrf_field(csrf));
    b.push_str("<div class=\"stack\"><label>Name<input type=\"text\" name=\"domain\" placeholder=\"app.example.com\" maxlength=\"253\" required></label>\
<label>Port your app listens on<input type=\"number\" name=\"port\" placeholder=\"3000\" min=\"1\" max=\"65535\" required></label></div>\
<button class=\"btn primary\" type=\"submit\">Add site</button></form></div>");
    b.push_str("<div class=\"card\"><h2>Your sites</h2>");
    let sites: Vec<(&str, &str)> = list
        .lines()
        .filter_map(|l| l.split_once("  ->  127.0.0.1:"))
        .collect();
    if sites.is_empty() {
        b.push_str("<p class=\"sub\">None yet.</p>");
    }
    for (d, p) in sites {
        b.push_str(&format!(
            "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\"><code>https://{}</code></div><p class=\"sub\">passes visitors to your app on port {}</p></div><div class=\"fact\">{}</div></div>",
            esc(d),
            esc(p),
            button_form("/https/remove", csrf, &[("domain", d)], "Remove", "ghost small")
        ));
    }
    b.push_str("</div>");
    layout("Easy HTTPS", "/addons", &b, shell)
}

/// Backups: set up, run, test restore, schedule.
#[must_use]
pub fn backup_page(status: &str, installed: bool, csrf: &str, shell: &Shell) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Backups <small>encrypted, and proven to restore</small></h1></div>",
    );
    if !installed {
        b.push_str("<div class=\"card\"><p>The backup add-on is not installed yet.</p><a class=\"btn\" href=\"/addons\">Open Add-ons</a></div>");
        return layout("Backups", "/addons", &b, shell);
    }
    if status.trim() == "not set up" || status.trim().is_empty() {
        b.push_str("<p class=\"sub wide\">Backups go to a folder on this machine, so choose a second disk or a mounted share. A backup on the same disk does not survive a dead disk. Guard makes the password itself and keeps it in a root-only file.</p>");
        b.push_str("<div class=\"card\"><h2>Set up backups</h2><form method=\"post\" action=\"/backup/setup\">");
        b.push_str(&csrf_field(csrf));
        b.push_str("<div class=\"stack\"><label>Backup folder<input type=\"text\" name=\"repo\" placeholder=\"/mnt/backup/guard\" maxlength=\"200\" required></label>\
<label>What to back up (one full path per line)<textarea name=\"sources\" rows=\"3\" placeholder=\"/etc&#10;/var/www&#10;/home\" required></textarea></label></div>\
<button class=\"btn primary\" type=\"submit\">Set up backups</button></form></div>");
        return layout("Backups", "/addons", &b, shell);
    }
    let get = |k: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{k} ")))
            .unwrap_or("")
            .to_owned()
    };
    b.push_str(&format!("<div class=\"card\"><h2>Where</h2><p><code>{}</code></p><p class=\"sub\">Backs up: <code>{}</code></p></div>", esc(&get("repo")), esc(&get("sources"))));
    let line = |k: &str, label: &str| {
        let v = get(k);
        let (cls, text) = if v == "never" || v.is_empty() {
            ("bad", "Never".to_owned())
        } else if v.contains(" ok") {
            ("ok", v.clone())
        } else {
            ("bad", v.clone())
        };
        format!(
            "<div class=\"frow\"><div class=\"ftext\"><div class=\"ftitle\">{label}</div><p class=\"sub\">{}</p></div><div class=\"fact\"><span class=\"pill {cls}\">{}</span></div></div>",
            esc(&text),
            if cls == "ok" {
                "Good"
            } else {
                "Needs attention"
            }
        )
    };
    b.push_str("<div class=\"card\"><h2>Last runs</h2>");
    b.push_str(&line("backup", "Backup"));
    b.push_str(&line("test", "Test restore"));
    b.push_str("<p class=\"sub\">A backup counts only once a test restore has passed.</p></div>");
    b.push_str("<div class=\"card\"><h2>Do it now</h2><div class=\"row\">");
    b.push_str(&button_form("/backup/run", csrf, &[], "Back up now", "btn"));
    b.push_str(&button_form(
        "/backup/test",
        csrf,
        &[],
        "Test restore now",
        "ghost",
    ));
    b.push_str("</div></div><div class=\"card\"><h2>Every night</h2>");
    if get("schedule") == "on" {
        b.push_str("<p><span class=\"pill ok\">On</span> A backup at night, a test restore once a week.</p>");
        b.push_str(&button_form(
            "/backup/schedule-off",
            csrf,
            &[],
            "Turn off",
            "ghost",
        ));
    } else {
        b.push_str("<p class=\"sub\">Off. Turn it on so backups happen without you.</p>");
        b.push_str(&button_form(
            "/backup/schedule-on",
            csrf,
            &[],
            "Turn on",
            "btn",
        ));
    }
    b.push_str("</div>");
    layout("Backups", "/addons", &b, shell)
}

/// Code watch: choose project folders, scan now.
#[must_use]
pub fn code_page(status: &str, csrf: &str, shell: &Shell) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Code watch <small>known vulnerabilities in your packages</small></h1></div>",
    );
    b.push_str("<p class=\"sub wide\">Guard reads the lock files in the folders you choose and asks the public OSV database about each package. <b>Only package names and versions leave this server</b>, once a day, nothing else. Guard never changes your project; it only tells you.</p>");
    if status.trim().starts_with("on") {
        let get = |k: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(&format!("{k} ")))
                .unwrap_or("")
                .to_owned()
        };
        b.push_str(&format!("<div class=\"card\"><h2>Watching</h2><p><code>{}</code></p><p class=\"sub\">Last scan: {}. Known problems: {}.</p>", esc(&get("folders")), esc(&get("last")), esc(&get("known"))));
        b.push_str("<div class=\"row\">");
        b.push_str(&button_form("/code/scan", csrf, &[], "Scan now", "btn"));
        b.push_str(&button_form("/code/off", csrf, &[], "Turn off", "ghost"));
        b.push_str(
            "</div><p class=\"sub\">Turn on the phone alert for this in Settings.</p></div>",
        );
    } else {
        b.push_str(
            "<div class=\"card\"><h2>Turn on</h2><form method=\"post\" action=\"/code/on\">",
        );
        b.push_str(&csrf_field(csrf));
        b.push_str("<div class=\"stack\"><label>Project folders (one full path per line)<textarea name=\"folders\" rows=\"3\" placeholder=\"/var/www/shop\" required></textarea></label></div><button class=\"btn primary\" type=\"submit\">Turn on Code watch</button></form></div>");
    }
    b.push_str("<p class=\"sub wide\">Reads: package-lock.json, requirements.txt (pinned versions), Cargo.lock, composer.lock.</p>");
    layout("Code watch", "/addons", &b, shell)
}

/// The opt-in version notice.
#[must_use]
pub fn updatecheck_page(status: &str, csrf: &str, shell: &Shell) -> String {
    let get = |k: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{k} ")))
            .unwrap_or("")
            .to_owned()
    };
    let mut b = String::from(
        "<div class=\"top\"><h1>Version notice <small>is a newer Guard out?</small></h1></div>",
    );
    b.push_str("<p class=\"sub wide\">Off by default. When on, once a week Guard fetches one small file that holds only a version number, from the https address you choose. Nothing else is sent. Guard never downloads or installs a new version; it only tells you.</p>");
    b.push_str(&format!(
        "<div class=\"card\"><h2>Your version</h2><p>{}</p>",
        esc(&get("version"))
    ));
    if status.trim().starts_with("on") {
        b.push_str(&format!("<p class=\"sub\">Looks at <code>{}</code>. Last look: {}. Newest known: {}.</p><div class=\"row\">", esc(&get("address")), esc(&get("last")), esc(&get("newest"))));
        b.push_str(&button_form(
            "/updatecheck/now",
            csrf,
            &[],
            "Look now",
            "btn",
        ));
        b.push_str(&button_form(
            "/updatecheck/off",
            csrf,
            &[],
            "Turn off",
            "ghost",
        ));
        b.push_str(
            "</div><p class=\"sub\">Turn on the phone alert for this in Settings.</p></div>",
        );
    } else {
        b.push_str("</div><div class=\"card\"><h2>Turn on</h2><form method=\"post\" action=\"/updatecheck/on\">");
        b.push_str(&csrf_field(csrf));
        b.push_str("<div class=\"stack\"><label>Address of the version file (https)<input type=\"text\" name=\"address\" placeholder=\"https://example.org/guard/VERSION\" maxlength=\"200\" required></label></div><button class=\"btn primary\" type=\"submit\">Turn on</button></form></div>");
    }
    layout("Version notice", "/updates", &b, shell)
}

/// Outgoing lock: on or off.
#[must_use]
pub fn outbound_page(on: bool, csrf: &str, shell: &Shell) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Outgoing lock <small>stop a hacked program from phoning home</small></h1></div>",
    );
    b.push_str("<p class=\"sub wide\">A reverse shell, a coin miner or a tricked AI tool has to make a new outgoing connection. This lets new outgoing connections use only ordinary ports (names, time, web, SSH for git) and blocks the rest. Answers to incoming connections always work, so your own login and your website are not affected. A reboot clears it, and you can turn it off here at any time.</p>");
    if on {
        b.push_str("<div class=\"card\"><p><span class=\"pill ok\">On</span></p>");
        b.push_str(&button_form(
            "/outbound/off",
            csrf,
            &[("back", "/outbound")],
            "Turn off",
            "ghost",
        ));
    } else {
        b.push_str("<div class=\"card\"><p><span class=\"pill mute\">Off</span> If a program of yours needs another outgoing port (mail, a database service), set it from a terminal: <code>sudo guard outbound on 587</code>.</p>");
        b.push_str(&button_form(
            "/outbound/on",
            csrf,
            &[("back", "/outbound")],
            "Turn on",
            "btn",
        ));
    }
    b.push_str("</div>");
    layout("Outgoing lock", "/addons", &b, shell)
}

/// The rebuild file: export how this server is set up, and read the steps for a fresh one. Nothing is run.
#[must_use]
pub fn rebuild_page(csrf: &str, shell: &Shell) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Rebuild file <small>how to set up a new server like this one</small></h1></div>",
    );
    b.push_str("<p class=\"sub wide\">After a hack the right move is a fresh server, not a cleanup. This writes down how this server is set up: purpose, protections, add-ons, alert channel. It holds no password, key, token or alert address. The steps are only shown: <b>Guard runs nothing</b> from this page.</p>");
    b.push_str("<div class=\"card\"><h2>1. Write the file</h2><p class=\"sub\">Shows the file for this server. Copy it into a file called <code>guard.toml</code> and keep it somewhere safe, off this server.</p>");
    b.push_str(&button_form(
        "/rebuild/export",
        csrf,
        &[],
        "Show the file",
        "primary",
    ));
    b.push_str("</div><div class=\"card\"><h2>2. Read the steps for a new server</h2><p class=\"sub\">Paste a <code>guard.toml</code> (up to 4000 characters). Guard checks it and lists the exact commands you would run on the new server. It runs none of them.</p><form method=\"post\" action=\"/rebuild/plan\">");
    b.push_str(&csrf_field(csrf));
    b.push_str("<div class=\"stack\"><label>guard.toml<textarea name=\"file\" rows=\"10\" maxlength=\"4000\" required spellcheck=\"false\"></textarea></label></div><button class=\"btn primary\" type=\"submit\">Show the steps</button></form></div>");
    layout("Rebuild file", "/addons", &b, shell)
}

/// Many servers in one table, from report files the owner collected. Guard never connects to another server.
#[must_use]
pub fn fleet_page(csrf: &str, shell: &Shell) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Many servers <small>one table, worst first</small></h1></div>",
    );
    b.push_str("<p class=\"sub wide\">Guard holds no key to any other server and never connects to one. You collect each server's report yourself, in your own terminal, and put the files in one folder on this server. This page reads them and lists the servers worst first: most failing Must items, then lowest score.</p>");
    b.push_str("<div class=\"card\"><h2>1. Collect a report from each server</h2><p class=\"sub\">From your own computer, once per server:</p><pre class=\"plan\">");
    b.push_str(&esc(&format!(
        "ssh web-01 'sudo guard check --json' | sudo tee {}/web-01.json >/dev/null",
        crate::fleet::DIR
    )));
    b.push_str("</pre><p class=\"sub\">The file name becomes the server's name in the table. Reports are read as plain text, never run, and anything odd in them is cleaned.</p></div>");
    b.push_str("<div class=\"card\"><h2>2. Show the table</h2>");
    b.push_str(&button_form(
        "/fleet/run",
        csrf,
        &[],
        "Read the reports",
        "primary",
    ));
    b.push_str("</div>");
    layout("Many servers", "/addons", &b, shell)
}

/// Hardware or passkey SSH keys: the steps (done on your own computer) and a check of a pasted public key.
#[must_use]
pub fn hwkeys_page(result: Option<&str>, csrf: &str, shell: &Shell) -> String {
    let mut b = String::from(
        "<div class=\"top\"><h1>Hardware keys <small>a login key that cannot be copied</small></h1></div>",
    );
    b.push_str("<p class=\"sub wide\">An ordinary SSH key is a file: a thief or a hacked laptop can copy it. A hardware (FIDO2 or passkey) key lives on a small device such as a YubiKey and needs a touch to log in, so a copied file is useless. The private part never leaves your device, so everything below happens on your own computer. Guard does not create the key and does not change who may log in from this page.</p>");
    b.push_str("<div class=\"card\"><h2>1. Create the key on your own computer</h2><pre class=\"plan\">ssh-keygen -t ed25519-sk -O resident -C \"my-yubikey\"</pre><p class=\"sub\">Plug the device in and touch it when asked. This writes a public key file ending in <code>.pub</code>. Needs OpenSSH 8.2 or newer on your computer and on this server.</p></div>");
    b.push_str("<div class=\"card\"><h2>2. Check the public key</h2><p class=\"sub\">Paste the contents of the <code>.pub</code> file (public part only, never the private file). Guard only reads the text and tells you whether it is a hardware key.</p><form method=\"post\" action=\"/hwkeys/check\">");
    b.push_str(&csrf_field(csrf));
    b.push_str("<div class=\"stack\"><label>Public key<textarea name=\"key\" rows=\"3\" maxlength=\"2000\" required spellcheck=\"false\"></textarea></label></div><button class=\"btn primary\" type=\"submit\">Check it</button></form>");
    if let Some(r) = result {
        b.push_str(&format!("<p><b>{}</b></p>", esc(r)));
    }
    b.push_str("</div><div class=\"card\"><h2>3. Put it on the server</h2><p class=\"sub\">Keep your current login open. From your own computer: <code>ssh-copy-id -i ~/.ssh/id_ed25519_sk.pub you@server</code>, then open a <b>new</b> terminal and log in with the device to make sure it works. Only then think about turning off password login on the Fixes page. For access that ends by itself, use the Access page.</p><a class=\"btn ghost\" href=\"/access\">Open Access</a></div>");
    layout("Hardware keys", "/addons", &b, shell)
}

/// The web firewall page.
#[must_use]
pub fn webfw_page(status: &str, recent: &str, csrf: &str, shell: &Shell) -> String {
    let first = status.lines().next().unwrap_or("off");
    let get = |k: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{k} ")))
            .unwrap_or("")
            .to_owned()
    };
    let mut b = String::from(
        "<div class=\"top\"><h1>Web firewall <small>for your Apache websites</small></h1></div>",
    );
    if first == "off" || first.is_empty() {
        b.push_str("<div class=\"card\"><p>The web firewall is not installed yet.</p><a class=\"btn\" href=\"/addons\">Open Add-ons</a></div>");
        return layout("Web firewall", "/addons", &b, shell);
    }
    b.push_str("<p class=\"sub wide\">It reads every request to your Apache websites and recognises common attacks such as SQL injection and cross-site scripting. Start in detect-only mode: attacks are logged and nothing is blocked. After a week, look at the list below. If it only names real attacks, switch to blocking.</p>");
    b.push_str("<div class=\"card\"><h2>Mode</h2>");
    match first {
        "block" => {
            b.push_str("<p><span class=\"pill ok\">Blocking</span> Requests the rules judge to be attacks are refused.</p>");
            b.push_str(&button_form(
                "/webfw/detect",
                csrf,
                &[],
                "Back to detect-only",
                "ghost",
            ));
        }
        "detect" => {
            b.push_str("<p><span class=\"pill mute\">Detect-only</span> Attacks are logged, nothing is blocked.</p>");
            b.push_str(&format!("<p class=\"sub\">Requests that would have been blocked in the log so far: <b>{}</b>.</p>", esc(&get("would_block"))));
            b.push_str(&button_form(
                "/webfw/block",
                csrf,
                &[],
                "Start blocking",
                "btn",
            ));
        }
        _ => b.push_str(
            "<p>The mode could not be read. Run <code>sudo guard webfw status</code>.</p>",
        ),
    }
    if get("rules") == "no" {
        b.push_str(
            "<p class=\"sub\">The OWASP rule set was not found, so little will be recognised.</p>",
        );
    }
    b.push_str("</div><div class=\"card\"><h2>What it noticed</h2><pre class=\"plan\">");
    b.push_str(&esc(recent));
    b.push_str("</pre><p class=\"sub\">Rule names with how many times each fired in the recent log. Guard cannot tell which of them were real attacks: you can.</p></div>");
    layout("Web firewall", "/addons", &b, shell)
}

#[cfg(test)]
mod access_tests {
    use super::*;

    #[test]
    fn stamps_read_plainly_and_hostile_text_is_escaped() {
        assert_eq!(nice_stamp("20261218173000Z"), "2026-12-18 17:30");
        assert_eq!(nice_stamp("x"), "x");
        let list = "0a1b2c3d  active   expires 20261218173000Z  /home/<script>alert(1)</script>/.ssh/authorized_keys\nNo temporary keys.\n";
        let shell = Shell {
            fixes: None,
            pending: None,
            purpose: None,
            refresh: false,
        };
        let html = access(list, "tok", &shell);
        assert!(!html.contains("<script>alert"), "path text must be escaped");
        assert!(html.contains("2026-12-18 17:30") && html.contains("/access/revoke"));
    }
}

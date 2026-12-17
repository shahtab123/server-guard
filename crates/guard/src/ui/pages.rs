//! HTML for every screen. All host-derived text goes through `esc`.

use crate::breakin::{BreakinList, ListStatus};
use crate::check::CheckReport;
use crate::finding::{GuardFinding, Status};
use crate::label::Label;
use crate::report::html_escape;
use crate::sanitize;

fn esc(s: &str) -> String {
    html_escape(s)
}

const NAV: &[(&str, &str)] = &[
    ("/", "Overview"),
    ("/fixes", "Fixes"),
    ("/monitor", "Monitor"),
    ("/history", "History"),
    ("/settings", "Settings"),
    ("/emergency", "Emergency"),
];

/// Wraps a screen body in the shared layout.
#[must_use]
pub fn layout(title: &str, active: &str, body: &str) -> String {
    let mut nav = String::new();
    for (href, label) in NAV {
        let cur = if *href == active { " aria-current=\"page\"" } else { "" };
        nav.push_str(&format!("<a href=\"{href}\"{cur}>{label}</a>"));
    }
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{} · OwnInternet Guard</title><link rel=\"stylesheet\" href=\"/app.css\"></head><body>\
<a class=\"skip\" href=\"#main\">Skip to content</a>\
<header><div class=\"brand\">OwnInternet <strong>Guard</strong></div><nav aria-label=\"Main\">{nav}</nav></header>\
<main id=\"main\">{body}</main>\
<footer>Runs on this server only. Nothing here is sent anywhere.</footer>\
<script src=\"/app.js\" defer></script></body></html>",
        esc(title)
    )
}

/// Page for visitors without a session.
#[must_use]
pub fn signed_out() -> String {
    layout(
        "Sign in",
        "",
        "<h1>Open the link from your terminal</h1>\
<p>This page needs the one-time link printed when you ran <code>sudo guard ui</code>. \
Run it again to get a new link.</p>",
    )
}

/// Simple message screen.
#[must_use]
pub fn message(title: &str, active: &str, text: &str) -> String {
    layout(title, active, &format!("<h1>{}</h1><p>{}</p>", esc(title), esc(text)))
}

fn csrf_field(csrf: &str) -> String {
    format!("<input type=\"hidden\" name=\"csrf\" value=\"{}\">", esc(csrf))
}

fn button_form(action: &str, csrf: &str, fields: &[(&str, &str)], label: &str, class: &str) -> String {
    let mut f = format!("<form method=\"post\" action=\"{action}\">{}", csrf_field(csrf));
    for (k, v) in fields {
        f.push_str(&format!("<input type=\"hidden\" name=\"{k}\" value=\"{}\">", esc(v)));
    }
    f.push_str(&format!("<button class=\"{class}\" type=\"submit\">{}</button></form>", esc(label)));
    f
}

/// Shield level 0..=3 from open findings.
#[must_use]
pub fn shield_level(report: &CheckReport) -> u8 {
    let open = |label: Label| {
        report
            .findings
            .iter()
            .any(|f| f.label == label && matches!(f.status, Status::Fail | Status::Unknown))
    };
    if open(Label::Must) {
        0
    } else if open(Label::Optional) {
        1
    } else if open(Label::Advanced) {
        2
    } else {
        3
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

/// Overview, or the first-run steps when no check has happened yet.
#[must_use]
pub fn overview(report: Option<&CheckReport>, csrf: &str, pending: Option<u64>) -> String {
    let mut body = String::new();
    if let Some(deadline) = pending {
        body.push_str(&pending_banner(deadline));
    }
    let Some(r) = report else {
        body.push_str(
            "<h1>Welcome</h1><p>Guard looks at this server and tells you, in plain words, what to fix. \
It changes nothing until you press a Fix button.</p>\
<ol class=\"steps\"><li><strong>Check</strong> the server (about 10 seconds).</li>\
<li><strong>Read</strong> what needs fixing. Must items come first.</li>\
<li><strong>Fix</strong> one thing at a time. Every fix shows its exact changes and can be undone.</li></ol>",
        );
        body.push_str(&button_form("/check", csrf, &[], "Run the first check", "primary"));
        return layout("Overview", "/", &body);
    };
    let level = shield_level(r);
    let must_open = r
        .findings
        .iter()
        .filter(|f| f.label == Label::Must && matches!(f.status, Status::Fail | Status::Unknown))
        .count();
    body.push_str(&format!(
        "<h1>{} {} to fix</h1>",
        r.things_to_fix,
        if r.things_to_fix == 1 { "thing" } else { "things" }
    ));
    body.push_str(&format!(
        "<div class=\"tiles\"><div class=\"tile\"><span class=\"k\">Shield</span><span class=\"v\">Level {level} of 3</span></div>\
<div class=\"tile\"><span class=\"k\">Score</span><span class=\"v\">{}/100</span><span class=\"m\">{}</span></div>\
<div class=\"tile\"><span class=\"k\">Must items open</span><span class=\"v\">{must_open}</span></div></div>",
        r.score.value,
        esc(score_meaning(r.score.value))
    ));
    if r.things_to_fix > 0 {
        body.push_str("<p><a class=\"btn primary\" href=\"/fixes\">Show me what to fix</a></p>");
    } else {
        body.push_str("<p>All checks pass.</p>");
    }
    body.push_str(&button_form("/check", csrf, &[], "Run the check again", "secondary"));
    for n in &r.notices {
        body.push_str(&format!("<p class=\"note\">{}</p>", esc(&sanitize::clean(n))));
    }
    layout("Overview", "/", &body)
}

fn pending_banner(deadline: u64) -> String {
    format!(
        "<section class=\"alert\" role=\"alert\"><h2>A change is waiting for you</h2>\
<p>Open a <strong>new</strong> SSH window and run <code>sudo guard confirm</code> to keep it. \
Do nothing and Guard puts everything back in <strong class=\"countdown\" data-deadline=\"{deadline}\">a few minutes</strong>.</p></section>"
    )
}

fn what_might_break(module: &str) -> &'static str {
    match module {
        "ssh.server" => "If your SSH key is not set up you could lose access. Guard refuses when password is the only way in, and a 5 minute timer puts everything back unless you confirm from a new SSH window.",
        "firewall.inbound" => "Ports you did not allow stop answering (your SSH port stays open). A 5 minute timer puts everything back unless you confirm from a new SSH window.",
        "kernel.sysctl" => "Rarely anything. A few VPN or routing setups rely on settings this changes.",
        "updates.auto" => "Security updates install by themselves and some services restart when they do.",
        "ssh.bruteforce" => "Too many wrong passwords bans that address for a while. Your own typos can do it too.",
        "user.admin" => "Adds or changes an admin account. Check the plan before you apply.",
        _ => "Guard shows the exact changes first and you can undo them.",
    }
}

fn card(f: &GuardFinding, csrf: &str) -> String {
    let status = match f.status {
        Status::Fail => "Needs fixing",
        Status::Unknown => "Could not check",
        Status::Pass => "OK",
        Status::Skip => "Skipped",
    };
    let mut c = format!(
        "<article class=\"card {}\"><h3>{}</h3><p class=\"meta\">{} · {} importance · {}</p>\
<p class=\"why\">{}</p>",
        f.severity.as_str(),
        esc(&f.title),
        esc(f.id.as_str()),
        f.severity.as_str(),
        status,
        esc(&f.explanation)
    );
    match &f.fix_id {
        Some(fix) if crate::profile::PERSONAL_MODULES.contains(&fix.as_str()) => {
            c.push_str(&format!(
                "<details><summary>What might break</summary><p>{}</p></details>",
                esc(what_might_break(fix))
            ));
            c.push_str(&button_form("/fix/plan", csrf, &[("module", fix)], "Review and fix", "primary"));
        }
        _ => c.push_str("<p class=\"note\">Guard cannot fix this one for you. The text above says what to do.</p>"),
    }
    c.push_str("</article>");
    c
}

/// Fixes grouped Must / Optional / Advanced.
#[must_use]
pub fn fixes(report: Option<&CheckReport>, csrf: &str) -> String {
    let Some(r) = report else {
        return layout("Fixes", "/fixes", "<h1>Fixes</h1><p>Run the check first, from the Overview.</p>");
    };
    let mut body = String::from("<h1>Fixes</h1>");
    for (label, blurb) in [
        (Label::Must, "Leaving these open puts the server at clear risk."),
        (Label::Optional, "Worth doing on most servers."),
        (Label::Advanced, "Extra protection that needs care."),
    ] {
        let items: Vec<&GuardFinding> = r
            .findings
            .iter()
            .filter(|f| f.label == label && matches!(f.status, Status::Fail | Status::Unknown))
            .collect();
        body.push_str(&format!("<section><h2>{} <span class=\"count\">{}</span></h2><p class=\"blurb\">{}</p>", label.as_str(), items.len(), blurb));
        if items.is_empty() {
            body.push_str("<p class=\"ok\">Nothing open here.</p>");
        }
        for f in items {
            body.push_str(&card(f, csrf));
        }
        body.push_str("</section>");
    }
    layout("Fixes", "/fixes", &body)
}

/// The exact plan, the rescue sheet and the Apply button.
#[must_use]
pub fn plan_review(module: &str, plan: &str, hash: &str, csrf: &str) -> String {
    let lockout = module == "ssh.server" || module == "firewall.inbound";
    let mut body = format!("<h1>Review: {}</h1><p>These are the exact changes. Nothing has happened yet.</p><pre class=\"plan\">{}</pre>", esc(module), esc(plan));
    if lockout {
        body.push_str(&rescue_box());
    }
    body.push_str("<div class=\"row\">");
    body.push_str(&button_form("/fix/apply", csrf, &[("module", module), ("hash", hash)], "Apply these changes", "primary"));
    body.push_str("<a class=\"btn secondary\" href=\"/fixes\">Cancel</a></div>");
    layout("Review", "/fixes", &body)
}

fn rescue_box() -> String {
    "<section class=\"rescue\"><h2>Rescue sheet</h2>\
<p>If you cannot log in afterwards, open your hosting provider's web console and run:</p>\
<pre>sudo guard undo --last</pre>\
<p>To keep the change, open a <strong>new</strong> SSH window and run:</p><pre>sudo guard confirm</pre>\
<p>You have 5 minutes. After that Guard undoes the change by itself.</p></section>"
        .to_owned()
}

/// Result of an apply.
#[must_use]
pub fn apply_result(module: &str, exit: i32, output: &str, deadline: Option<u64>) -> String {
    let mut body = String::new();
    if exit == 4 {
        if let Some(d) = deadline {
            body.push_str(&pending_banner(d));
        }
        body.push_str("<h1>Applied, waiting for you</h1>");
    } else if exit == 0 {
        body.push_str("<h1>Done</h1>");
    } else {
        body.push_str("<h1>Not applied</h1><p>Guard stopped or put things back. The details are below.</p>");
    }
    body.push_str(&format!("<p>Fix: <code>{}</code></p><pre class=\"plan\">{}</pre>", esc(module), esc(output)));
    body.push_str("<p><a class=\"btn primary\" href=\"/\">Back to overview</a></p>");
    layout("Result", "/fixes", &body)
}

fn list_html(name: &str, list: &BreakinList) -> String {
    let mut s = format!("<h3>{}</h3>", esc(name));
    match list.status {
        ListStatus::CouldNotList => s.push_str(&format!(
            "<p class=\"note\">{}</p>",
            esc(list.reason.as_deref().unwrap_or("could not list"))
        )),
        ListStatus::Ok if list.items.is_empty() => s.push_str("<p class=\"ok\">Nothing found.</p>"),
        ListStatus::Ok => {
            s.push_str("<ul class=\"untrusted\">");
            for item in list.items.iter().take(sanitize::MAX_LISTED_ITEMS) {
                s.push_str(&format!("<li>{}</li>", esc(&item.text)));
            }
            s.push_str("</ul>");
        }
    }
    s
}

/// Monitor: break-in inventory from the last check.
#[must_use]
pub fn monitor(report: Option<&CheckReport>) -> String {
    let mut body = String::from(
        "<h1>Monitor</h1><p>Live alerts and the web-shell watcher come in a later release. \
Until then this is what the last check saw. Read it and judge it yourself: text here comes from the server and is not trusted.</p>",
    );
    match report.and_then(|r| r.breakin.as_ref()) {
        None => body.push_str("<p>No check has run yet.</p>"),
        Some(b) => {
            body.push_str(&list_html("Users", &b.users));
            body.push_str(&list_html("SSH key fingerprints", &b.ssh_key_fingerprints));
            body.push_str(&list_html("Scheduled jobs", &b.scheduled_jobs));
            body.push_str(&list_html("Services", &b.services));
            body.push_str(&list_html("Listening ports", &b.listeners));
        }
    }
    layout("Monitor", "/monitor", &body)
}

/// History screen.
#[must_use]
pub fn history(text: &str) -> String {
    layout("History", "/history", &format!("<h1>History</h1><pre class=\"plan\">{}</pre>", esc(text)))
}

/// Settings screen (read only for now).
#[must_use]
pub fn settings(version: &str, port: u16) -> String {
    layout(
        "Settings",
        "/settings",
        &format!(
            "<h1>Settings</h1><dl><dt>Version</dt><dd>{}</dd><dt>Profile</dt><dd>Personal</dd>\
<dt>Address</dt><dd>127.0.0.1:{port} (this server only)</dd>\
<dt>Web process</dt><dd>unprivileged user, no root</dd>\
<dt>Add-ons, Traps, Updates</dt><dd>Coming later</dd></dl>",
            esc(version)
        ),
    )
}

/// Emergency screen: rescue sheet and Undo last.
#[must_use]
pub fn emergency(csrf: &str, pending: Option<u64>) -> String {
    let mut body = String::new();
    if let Some(d) = pending {
        body.push_str(&pending_banner(d));
    }
    body.push_str("<h1>Emergency</h1>");
    body.push_str(&rescue_box());
    body.push_str("<h2>Undo the last change</h2><p>Puts back what the last Guard fix changed.</p>");
    body.push_str(&button_form("/undo", csrf, &[], "Undo the last change", "danger"));
    layout("Emergency", "/emergency", &body)
}

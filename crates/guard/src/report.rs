//! `guard report`: text, Markdown, JSON and HTML. Escapes everything in HTML.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::check::CheckReport;
use crate::finding::Status;
use crate::sanitize;

/// Output format for a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    /// Plain text for terminals.
    Text,
    /// Markdown document.
    Markdown,
    /// Pretty JSON.
    Json,
    /// Escaped HTML page.
    Html,
}

/// Renders a check report. When `before` is set, includes a change section.
pub fn render_report(
    report: &CheckReport,
    format: ReportFormat,
    before: Option<&CheckReport>,
) -> anyhow::Result<String> {
    match format {
        ReportFormat::Json => {
            let value = if let Some(prev) = before {
                serde_json::json!({
                    "current": report,
                    "before": prev,
                    "changes": diff_findings(prev, report),
                })
            } else {
                serde_json::to_value(report)?
            };
            Ok(serde_json::to_string_pretty(&value)?)
        }
        ReportFormat::Text => Ok(render_text(report, before)),
        ReportFormat::Markdown => Ok(render_markdown(report, before)),
        ReportFormat::Html => Ok(render_html(report, before)),
    }
}

#[derive(Debug, Clone, serde::Serialize)]
struct FindingChange {
    id: String,
    from: String,
    to: String,
}

fn diff_findings(before: &CheckReport, after: &CheckReport) -> Vec<FindingChange> {
    let mut prev: BTreeMap<&str, Status> = BTreeMap::new();
    for f in &before.findings {
        prev.insert(f.id.as_str(), f.status);
    }
    let mut changes = Vec::new();
    let mut seen = BTreeMap::new();
    for f in &after.findings {
        seen.insert(f.id.as_str(), f.status);
        match prev.get(f.id.as_str()) {
            Some(old) if *old != f.status => changes.push(FindingChange {
                id: f.id.clone(),
                from: old.as_str().into(),
                to: f.status.as_str().into(),
            }),
            None => changes.push(FindingChange {
                id: f.id.clone(),
                from: "missing".into(),
                to: f.status.as_str().into(),
            }),
            _ => {}
        }
    }
    for (id, old) in prev {
        if !seen.contains_key(id) {
            changes.push(FindingChange {
                id: id.into(),
                from: old.as_str().into(),
                to: "missing".into(),
            });
        }
    }
    changes.sort_by(|a, b| a.id.cmp(&b.id));
    changes
}

fn render_text(report: &CheckReport, before: Option<&CheckReport>) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} things to fix",
        report.things_to_fix
    );
    let _ = writeln!(out, "Score: {}/100", report.score.value);
    let _ = writeln!(out);
    if let Some(prev) = before {
        let changes = diff_findings(prev, report);
        let _ = writeln!(out, "Changes since --before ({}):", changes.len());
        for c in &changes {
            let _ = writeln!(out, "  {} : {} -> {}", c.id, c.from, c.to);
        }
        let _ = writeln!(out);
    }
    for f in &report.findings {
        if f.status == Status::Pass || f.status == Status::Skip {
            continue;
        }
        let _ = writeln!(
            out,
            "[{}] {} ({}) {} — {}",
            f.status.as_str().to_ascii_uppercase(),
            f.id,
            f.label.as_str(),
            f.severity.as_str(),
            sanitize::clean(&f.title)
        );
        let _ = writeln!(out, "  {}", sanitize::clean(&f.explanation));
        if let Some(fix) = &f.fix_id {
            let _ = writeln!(out, "  fix: {fix}");
        }
        let _ = writeln!(out, "  next_step: {}", f.next_step.as_str());
        let _ = writeln!(out);
    }
    out
}

fn render_markdown(report: &CheckReport, before: Option<&CheckReport>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Guard report");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "**{} things to fix** — score **{}/100**",
        report.things_to_fix, report.score.value
    );
    let _ = writeln!(out);
    if let Some(prev) = before {
        let changes = diff_findings(prev, report);
        let _ = writeln!(out, "## Changes");
        for c in &changes {
            let _ = writeln!(out, "- `{}`: {} → {}", c.id, c.from, c.to);
        }
        let _ = writeln!(out);
    }
    let _ = writeln!(out, "## Findings");
    for f in &report.findings {
        if f.status == Status::Pass || f.status == Status::Skip {
            continue;
        }
        let _ = writeln!(
            out,
            "### {} — {}",
            f.id,
            md_escape(&f.title)
        );
        let _ = writeln!(
            out,
            "- status: `{}` · label: {} · severity: {}",
            f.status.as_str(),
            f.label.as_str(),
            f.severity.as_str()
        );
        let _ = writeln!(out, "- {}", md_escape(&f.explanation));
        if let Some(fix) = &f.fix_id {
            let _ = writeln!(out, "- fix: `{fix}`");
        }
        let _ = writeln!(out, "- next_step: `{}`", f.next_step.as_str());
        let _ = writeln!(out);
    }
    out
}

fn render_html(report: &CheckReport, before: Option<&CheckReport>) -> String {
    let mut out = String::new();
    out.push_str("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">");
    out.push_str("<title>");
    out.push_str(&html_escape("Guard report"));
    out.push_str("</title></head><body>");
    out.push_str("<h1>");
    out.push_str(&html_escape("Guard report"));
    out.push_str("</h1>");
    out.push_str("<p><strong>");
    out.push_str(&html_escape(&format!("{} things to fix", report.things_to_fix)));
    out.push_str("</strong> — score <strong>");
    out.push_str(&html_escape(&report.score.value.to_string()));
    out.push_str("</strong>/100</p>");

    if let Some(prev) = before {
        let changes = diff_findings(prev, report);
        out.push_str("<h2>");
        out.push_str(&html_escape("Changes"));
        out.push_str("</h2><ul>");
        for c in &changes {
            out.push_str("<li><code>");
            out.push_str(&html_escape(&c.id));
            out.push_str("</code>: ");
            out.push_str(&html_escape(&c.from));
            out.push_str(" → ");
            out.push_str(&html_escape(&c.to));
            out.push_str("</li>");
        }
        out.push_str("</ul>");
    }

    out.push_str("<h2>");
    out.push_str(&html_escape("Findings"));
    out.push_str("</h2>");
    for f in &report.findings {
        if f.status == Status::Pass || f.status == Status::Skip {
            continue;
        }
        out.push_str("<section><h3>");
        out.push_str(&html_escape(&f.id));
        out.push_str(" — ");
        out.push_str(&html_escape(&f.title));
        out.push_str("</h3><p>");
        out.push_str(&html_escape(&f.explanation));
        out.push_str("</p><ul>");
        out.push_str("<li>status: ");
        out.push_str(&html_escape(f.status.as_str()));
        out.push_str("</li><li>label: ");
        out.push_str(&html_escape(f.label.as_str()));
        out.push_str("</li><li>severity: ");
        out.push_str(&html_escape(f.severity.as_str()));
        out.push_str("</li><li>next_step: ");
        out.push_str(&html_escape(f.next_step.as_str()));
        out.push_str("</li>");
        if let Some(fix) = &f.fix_id {
            out.push_str("<li>fix: ");
            out.push_str(&html_escape(fix));
            out.push_str("</li>");
        }
        out.push_str("</ul></section>");
    }
    out.push_str("</body></html>");
    out
}

/// Escapes text for HTML text and attributes.
#[must_use]
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() && c != '\n' && c != '\t' => {}
            c => out.push(c),
        }
    }
    out
}

fn md_escape(input: &str) -> String {
    sanitize::clean(input)
        .replace('|', "\\|")
        .replace('`', "'")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escapes_brackets_and_ampersand() {
        assert_eq!(html_escape("a<b>&\"'"), "a&lt;b&gt;&amp;&quot;&#39;");
    }
}

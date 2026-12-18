//! `guard fleet summary <report.json>...`: one table for many servers.
//!
//! Guard holds no key to any other server and never connects to one. You collect each server's report
//! yourself, for example `ssh web-01 'sudo guard check --json' > reports/web-01.json`, and this reads the
//! files. A report from another server is treated as untrusted text: names and titles are cleaned and the
//! file size is capped.

use crate::check::CheckReport;
use crate::finding::Status;
use crate::label::Label;
use crate::sanitize;

const MAX_BYTES: u64 = 4 << 20;

/// One server's line in the table.
#[derive(Debug, PartialEq, Eq)]
pub struct Row {
    /// Name (the file name without `.json`).
    pub name: String,
    /// Score 0..=100.
    pub score: u32,
    /// Things to fix (failed plus unknown).
    pub to_fix: u32,
    /// Must items that fail.
    pub must_failing: Vec<String>,
}

/// Reads a report and turns it into a row, or says why it cannot.
pub fn row(name: &str, json: &[u8]) -> Result<Row, String> {
    let r: CheckReport = serde_json::from_slice(json).map_err(|_| "not a Guard check report (expected the output of guard check --json)".to_owned())?;
    if r.tool != "guard" {
        return Err("not a Guard check report".into());
    }
    let must_failing = r.findings.iter().filter(|f| f.label == Label::Must && f.status == Status::Fail).map(|f| sanitize::clean(&f.title)).collect();
    Ok(Row { name: sanitize::clean(name), score: r.score.value, to_fix: r.things_to_fix, must_failing })
}

/// The text table, worst server first.
#[must_use]
pub fn table(mut rows: Vec<Row>, problems: &[(String, String)]) -> String {
    rows.sort_by(|a, b| b.must_failing.len().cmp(&a.must_failing.len()).then(a.score.cmp(&b.score)).then(a.name.cmp(&b.name)));
    let w = rows.iter().map(|r| r.name.chars().count()).max().unwrap_or(6).max(6);
    let mut out = format!("{:<w$}  {:>5}  {:>6}  {}\n", "server", "score", "to fix", "Must items failing");
    for r in &rows {
        let must = if r.must_failing.is_empty() { "none".to_owned() } else { format!("{}: {}", r.must_failing.len(), r.must_failing.iter().take(3).cloned().collect::<Vec<_>>().join("; ")) };
        out.push_str(&format!("{:<w$}  {:>5}  {:>6}  {}\n", r.name, r.score, r.to_fix, must));
    }
    for (n, why) in problems {
        out.push_str(&format!("{}: skipped, {why}\n", sanitize::clean(n)));
    }
    if rows.is_empty() {
        out.push_str("No usable reports.\n");
    }
    out
}

/// `guard fleet summary <report.json>...`
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    let Some((cmd, files)) = args.split_first() else { anyhow::bail!("usage: guard fleet summary <report.json>...") };
    anyhow::ensure!(cmd == "summary" && !files.is_empty(), "usage: guard fleet summary <report.json>...");
    let (mut rows, mut problems) = (Vec::new(), Vec::new());
    for f in files {
        let p = std::path::Path::new(f);
        let name = p.file_stem().map_or_else(|| f.clone(), |s| s.to_string_lossy().into_owned());
        match std::fs::symlink_metadata(p) {
            Ok(m) if m.is_file() && m.len() <= MAX_BYTES => match std::fs::read(p) {
                Ok(b) => match row(&name, &b) {
                    Ok(r) => rows.push(r),
                    Err(e) => problems.push((name, e)),
                },
                Err(e) => problems.push((name, e.to_string())),
            },
            Ok(_) => problems.push((name, "not a plain file, or larger than 4 MB".into())),
            Err(e) => problems.push((name, e.to_string())),
        }
    }
    let worst = rows.iter().any(|r| !r.must_failing.is_empty());
    print!("{}", table(rows, &problems));
    Ok(u8::from(worst))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(must_fail: bool, score: u32) -> String {
        let status = if must_fail { "fail" } else { "pass" };
        format!(
            r#"{{"tool":"guard","schema":1,"findings":[{{"id":"SSH-001","status":"{status}","severity":"high","label":"Must","title":"Password login is on\u001b[31m","explanation":"x","fix_id":null,"next_step":"owner"}}],"score":{{"value":{score},"passed_weight":0,"failed_weight":0,"unknown_weight":0,"failed_count":0,"unknown_count":0}},"things_to_fix":{},"notices":[]}}"#,
            u32::from(must_fail)
        )
    }

    #[test]
    fn worst_server_comes_first_and_hostile_text_is_cleaned() {
        let a = row("good", report(false, 95).as_bytes()).unwrap();
        let b = row("bad\u{1b}[2J", report(true, 40).as_bytes()).unwrap();
        let t = table(vec![a, b], &[("junk".into(), row("junk", b"{}").unwrap_err())]);
        let lines: Vec<&str> = t.lines().collect();
        assert!(lines[1].starts_with("bad") && lines[2].starts_with("good"), "{t}");
        assert!(!t.contains('\u{1b}'), "{t}");
        assert!(t.contains("junk: skipped"));
    }

    #[test]
    fn another_tools_json_is_refused() {
        assert!(row("x", br#"{"tool":"other","schema":1}"#).is_err());
    }
}

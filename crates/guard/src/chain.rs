//! A history file where every line carries a short hash of the line before it.
//!
//! If someone edits or deletes a line later, the hashes after it stop matching and `guard history verify`
//! names the first bad line. A second small file holds the hash of the newest line, so cutting lines off
//! the end is noticed too. Limit: someone with root who rewrites both files completely cannot be detected
//! by this alone; copy the history off the server if that matters.

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

const MARK: &str = "  ·#";
const START: &str = "start";

/// The first 16 hex characters of SHA-256 of `text` (computed by the system's `sha256sum`).
fn digest(text: &str) -> Option<String> {
    let mut child = Command::new("/usr/bin/sha256sum")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(text.as_bytes()).ok()?;
    let out = child.wait_with_output().ok()?;
    let s = String::from_utf8(out.stdout).ok()?;
    let h: String = s.chars().take(16).collect();
    (h.len() == 16 && h.chars().all(|c| c.is_ascii_hexdigit())).then_some(h)
}

fn link(prev: &str, text: &str) -> Option<String> {
    digest(&format!("{prev}\n{text}"))
}

/// Splits `text  ·#hash` into its two parts.
#[must_use]
pub fn split(line: &str) -> (&str, Option<&str>) {
    match line.rsplit_once(MARK) {
        Some((t, h)) if h.len() == 16 && h.chars().all(|c| c.is_ascii_hexdigit()) => (t, Some(h)),
        _ => (line, None),
    }
}

fn tip_path(file: &Path) -> std::path::PathBuf {
    file.with_extension("tip")
}

/// Adds one line. The line may not contain a line break.
pub fn append(file: &Path, text: &str) {
    if let Some(dir) = file.parent() {
        let _ = std::os::unix::fs::DirBuilderExt::mode(
            std::fs::DirBuilder::new().recursive(true),
            0o700,
        )
        .create(dir);
    }
    let text = text.replace(['\n', '\r'], " ");
    let existing = std::fs::read_to_string(file).unwrap_or_default();
    let prev = existing
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .and_then(|l| split(l).1.map(str::to_owned))
        .unwrap_or_else(|| START.to_owned());
    let Some(h) = link(&prev, &text) else {
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(file)
            .and_then(|mut f| writeln!(f, "{text}"));
        return;
    };
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(file)
        .and_then(|mut f| writeln!(f, "{text}{MARK}{h}"));
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(tip_path(file))
        .and_then(|mut f| write!(f, "{h}"));
}

/// What `verify` found.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// All chained lines match; `older` lines before the chain began are not covered.
    Unbroken { chained: usize, older: usize },
    /// The first line (1 is the oldest) that does not match, and why.
    Broken { line: usize, why: &'static str },
}

/// Checks a history file's text. `tip` is the saved hash of the newest line, if the file exists.
#[must_use]
pub fn verify(text: &str, tip: Option<&str>) -> Verdict {
    let mut prev = START.to_owned();
    let (mut chained, mut older) = (0, 0);
    for (i, line) in text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
    {
        let (body, tag) = split(line);
        match tag {
            None if chained == 0 => older += 1,
            None => {
                return Verdict::Broken {
                    line: i + 1,
                    why: "a line without its hash was added or changed",
                };
            }
            Some(h) => {
                if link(&prev, body).as_deref() != Some(h) {
                    return Verdict::Broken {
                        line: i + 1,
                        why: "this line or one before it was changed or removed",
                    };
                }
                prev = h.to_owned();
                chained += 1;
            }
        }
    }
    if let Some(t) = tip {
        if chained == 0 || prev != t.trim() {
            return Verdict::Broken {
                line: text.lines().count() + 1,
                why: "lines were cut off the end",
            };
        }
    }
    Verdict::Unbroken { chained, older }
}

/// `guard history verify`.
pub fn cli_verify(file: &Path) -> anyhow::Result<u8> {
    let text = std::fs::read_to_string(file).unwrap_or_default();
    let tip = std::fs::read_to_string(tip_path(file)).ok();
    match verify(&text, tip.as_deref()) {
        Verdict::Unbroken { chained: 0, older } => {
            println!(
                "Nothing to check yet ({older} older lines, written before hashes were added)."
            );
            Ok(0)
        }
        Verdict::Unbroken { chained, older } => {
            println!(
                "History is unbroken: {chained} lines match their hashes{}.",
                if older > 0 {
                    format!(" ({older} older lines are not covered)")
                } else {
                    String::new()
                }
            );
            println!(
                "This catches edits and deleted lines. Someone with full root access who rewrote the whole file would not be caught; copy it off the server if that matters."
            );
            Ok(0)
        }
        Verdict::Broken { line, why } => {
            println!("History was changed. First problem at line {line}: {why}.");
            Ok(1)
        }
    }
}

/// Removes the hash for showing to people.
#[must_use]
pub fn plain(line: &str) -> &str {
    split(line).0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("guard-chain-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("history.log")
    }

    #[test]
    fn a_fresh_chain_verifies_and_older_lines_are_allowed_first() {
        let f = tmp("a");
        std::fs::write(&f, "2026-01-01  install x: done\n").unwrap();
        append(&f, "2026-01-02  remove x: done");
        append(&f, "2026-01-03  install y: done");
        let t = std::fs::read_to_string(&f).unwrap();
        let tip = std::fs::read_to_string(tip_path(&f)).ok();
        assert_eq!(
            verify(&t, tip.as_deref()),
            Verdict::Unbroken {
                chained: 2,
                older: 1
            }
        );
        assert_eq!(
            plain(t.lines().nth(1).unwrap()),
            "2026-01-02  remove x: done"
        );
    }

    #[test]
    fn edits_removals_insertions_and_cutting_the_end_are_found() {
        let f = tmp("b");
        for n in 1..=4 {
            append(&f, &format!("line {n}"));
        }
        let t = std::fs::read_to_string(&f).unwrap();
        let tip = std::fs::read_to_string(tip_path(&f)).unwrap();
        let lines: Vec<&str> = t.lines().collect();
        let edited = t.replacen("line 2", "line X", 1);
        assert!(matches!(
            verify(&edited, Some(&tip)),
            Verdict::Broken { line: 2, .. }
        ));
        let removed = [lines[0], lines[2], lines[3]].join("\n");
        assert!(matches!(
            verify(&removed, Some(&tip)),
            Verdict::Broken { line: 2, .. }
        ));
        let inserted = [lines[0], lines[1], "forged line", lines[2], lines[3]].join("\n");
        assert!(matches!(
            verify(&inserted, Some(&tip)),
            Verdict::Broken { line: 3, .. }
        ));
        let cut = lines[..3].join("\n");
        assert!(
            matches!(verify(&cut, Some(&tip)), Verdict::Broken { .. }),
            "cutting the end is noticed through the tip file"
        );
        assert!(matches!(
            verify(&t, Some(&tip)),
            Verdict::Unbroken {
                chained: 4,
                older: 0
            }
        ));
    }

    #[test]
    fn a_line_break_in_text_cannot_forge_a_second_line() {
        let f = tmp("c");
        append(&f, "a\nb  ·#0123456789abcdef");
        let t = std::fs::read_to_string(&f).unwrap();
        assert_eq!(t.lines().count(), 1);
    }
}

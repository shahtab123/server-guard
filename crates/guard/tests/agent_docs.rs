//! Keeps AGENTS.md, the skill file and llms.txt in step with the program.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// Every subcommand the real binary lists in `guard --help`.
fn real_commands() -> BTreeSet<String> {
    let out = Command::new(env!("CARGO_BIN_EXE_guard"))
        .arg("--help")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut set = BTreeSet::new();
    let mut in_cmds = false;
    for line in text.lines() {
        if line.starts_with("Commands:") {
            in_cmds = true;
            continue;
        }
        if in_cmds {
            if !line.starts_with("  ") {
                break;
            }
            if let Some(w) = line.split_whitespace().next() {
                set.insert(w.to_owned());
            }
        }
    }
    set
}

const DOCS: [&str; 2] = ["AGENTS.md", "skills/guard-server-security/SKILL.md"];

#[test]
fn every_command_the_docs_name_exists() {
    let real = real_commands();
    assert!(real.contains("check") && real.contains("mcp"), "{real:?}");
    for doc in DOCS {
        let text = read(doc);
        for part in text.split("`guard ").skip(1) {
            let word: String = part
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect();
            assert!(
                real.contains(&word),
                "{doc} names `guard {word}` which does not exist"
            );
        }
    }
}

#[test]
fn docs_list_exactly_the_mcp_tools_and_the_default_modules() {
    for doc in DOCS {
        let text = read(doc);
        for t in guard::mcp::tool_names() {
            assert!(text.contains(&t), "{doc} does not mention {t}");
        }
        for m in guard::profile::PERSONAL_MODULES {
            assert!(text.contains(m), "{doc} does not mention module {m}");
        }
        // No tool name the program does not offer.
        let tools = guard::mcp::tool_names();
        for part in text.split("guard_").skip(1) {
            let word: String = part
                .chars()
                .take_while(|c| c.is_ascii_lowercase())
                .collect();
            let full = format!("guard_{word}");
            assert!(
                tools.contains(&full),
                "{doc} names a tool that does not exist: {full}"
            );
        }
    }
}

#[test]
fn docs_keep_the_owner_only_rule() {
    for doc in DOCS {
        let text = read(doc);
        for cmd in ["apply", "confirm", "undo"] {
            assert!(
                text.contains(&format!("guard {cmd}")),
                "{doc} must name `guard {cmd}` as off limits"
            );
            assert!(!guard::agent::agent_allows(cmd));
        }
        assert!(text.contains("owner"), "{doc}");
        assert!(text.contains("untrusted"), "{doc}");
    }
}

#[test]
fn readme_paste_text_matches_the_program_and_the_rules() {
    let readme = read("README.md");
    let block = readme
        .split("<!-- paste:start -->")
        .nth(1)
        .and_then(|s| s.split("<!-- paste:end -->").next())
        .expect("README has the paste block");
    let real = real_commands();
    let inner = block
        .trim()
        .trim_start_matches("```text")
        .trim_end_matches("```")
        .trim();
    assert_eq!(
        inner,
        guard::agent::ASSISTANT_PROMPT,
        "README and the web page must show the same text"
    );
    for part in block.split("`guard ").skip(1) {
        let word: String = part
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        assert!(
            real.contains(&word),
            "README paste text names `guard {word}`"
        );
    }
    for must in [
        "AGENTS.md",
        "guard doctor",
        "guard check",
        "guard plan",
        "guard apply",
        "guard confirm",
        "guard undo",
        "untrusted",
        "password",
    ] {
        assert!(block.contains(must), "paste text must contain {must}");
    }
    // Everything it forbids really is off limits to the agent account.
    for cmd in ["apply", "confirm", "undo"] {
        assert!(!guard::agent::agent_allows(cmd));
    }
    assert!(
        block.lines().all(|l| l.len() < 140),
        "keep it short enough to read"
    );
    assert!(root().join("AGENTS.md").exists());
}

#[test]
fn llms_txt_links_files_that_exist() {
    let text = read("llms.txt");
    let mut n = 0;
    for part in text.split("](").skip(1) {
        let path = part.split(')').next().unwrap();
        assert!(
            root().join(path).exists(),
            "llms.txt links {path}, which is missing"
        );
        n += 1;
    }
    assert!(n >= 3);
}

#[test]
fn skill_file_has_the_header_assistants_need() {
    let text = read("skills/guard-server-security/SKILL.md");
    assert!(text.starts_with("---\nname: guard-server-security\ndescription: "));
}

#[test]
fn every_helper_operation_and_add_on_is_in_the_docs() {
    let helper = read("crates/guard/src/ui/helper.rs");
    let ui_doc = read("docs/ui.md");
    let mut ops = BTreeSet::new();
    for line in helper.lines() {
        if let Some(rest) = line.trim_start().strip_prefix("(\"")
            && let Some((name, tail)) = rest.split_once('"')
            && tail.starts_with(", [")
            && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        {
            ops.insert(name.to_owned());
        }
    }
    assert!(
        ops.len() > 40,
        "found too few helper operations ({}), the pattern needs updating",
        ops.len()
    );
    let missing: Vec<&String> = ops
        .iter()
        .filter(|o| !ui_doc.contains(&format!("`{o}`")))
        .collect();
    assert!(
        missing.is_empty(),
        "docs/ui.md does not list these helper operations: {missing:?}"
    );
    let readme = read("README.md").to_lowercase();
    for id in guard::addons::IDS {
        assert!(
            readme.contains(id),
            "the README does not mention the {id} add-on"
        );
    }
}

//! `guard rebuild`: write down how this server is set up, and list the steps to set up a new one the same way.
//!
//! `export` saves what is on: fixes, add-ons, decoys, alert kinds. It never stores an alert address, a token,
//! a key or a password. `plan` reads such a file and prints the exact commands; it runs nothing.
//! After a break-in, rebuild from a clean image and use this file to get back to the same protection.

use std::path::Path;

use crate::sanitize;

/// What a guard.toml says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spec {
    /// Server purpose key (may be empty).
    pub purpose: String,
    /// Fix modules that were on.
    pub modules: Vec<String>,
    /// Add-ons that were installed.
    pub addons: Vec<String>,
    /// Decoy files were planted.
    pub decoys: bool,
    /// The fake AI service was on.
    pub fake_ai: bool,
    /// Alert channel kind (never its address).
    pub alert_channel: String,
    /// Alert event keys.
    pub alert_events: Vec<String>,
    /// Machine-speed limit as `<count> <minutes>`.
    pub speed: String,
}

fn list(items: &[String]) -> String {
    format!(
        "[{}]",
        items
            .iter()
            .map(|i| format!("\"{i}\""))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// The file text.
#[must_use]
pub fn render(s: &Spec) -> String {
    format!(
        "# Written by guard rebuild export. It holds no password, key, token or alert address.\n\
         # Read it with: guard rebuild plan guard.toml\n\
         purpose = \"{}\"\n\
         modules = {}\n\
         addons = {}\n\
         decoys = {}\n\
         fake_ai = {}\n\
         alert_channel = \"{}\"\n\
         alert_events = {}\n\
         speed = \"{}\"\n",
        s.purpose,
        list(&s.modules),
        list(&s.addons),
        s.decoys,
        s.fake_ai,
        s.alert_channel,
        list(&s.alert_events),
        s.speed
    )
}

fn word_ok(w: &str) -> bool {
    !w.is_empty()
        && w.len() <= 40
        && w.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn parse_list(v: &str) -> Result<Vec<String>, String> {
    let inner = v
        .trim()
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .ok_or("a list must look like [\"a\", \"b\"]")?;
    inner
        .split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(|x| {
            let w = x
                .strip_prefix('"')
                .and_then(|y| y.strip_suffix('"'))
                .ok_or("list items need double quotes")?;
            if word_ok(w) {
                Ok(w.to_owned())
            } else {
                Err("a list item has odd characters".to_owned())
            }
        })
        .collect()
}

/// Reads a guard.toml. Unknown keys, unknown fixes or add-ons and odd characters are refused.
pub fn parse(text: &str) -> Result<Spec, String> {
    let mut s = Spec::default();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = |m: &str| format!("line {}: {m}", n + 1);
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| at("expected key = value"))?;
        let (k, v) = (k.trim(), v.trim());
        let text_val = || -> Result<String, String> {
            let t = v
                .strip_prefix('"')
                .and_then(|y| y.strip_suffix('"'))
                .ok_or_else(|| at("text needs double quotes"))?;
            if t.is_empty()
                || word_ok(t)
                || (k == "speed" && t.chars().all(|c| c.is_ascii_digit() || c == ' '))
            {
                Ok(t.to_owned())
            } else {
                Err(at("odd characters"))
            }
        };
        let flag = || match v {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(at("expected true or false")),
        };
        match k {
            "purpose" => s.purpose = text_val()?,
            "alert_channel" => s.alert_channel = text_val()?,
            "speed" => s.speed = text_val()?,
            "modules" => s.modules = parse_list(v).map_err(|e| at(&e))?,
            "addons" => s.addons = parse_list(v).map_err(|e| at(&e))?,
            "alert_events" => s.alert_events = parse_list(v).map_err(|e| at(&e))?,
            "decoys" => s.decoys = flag()?,
            "fake_ai" => s.fake_ai = flag()?,
            _ => return Err(at(&format!("unknown setting {}", sanitize::clean(k)))),
        }
    }
    if let Some(m) = s
        .modules
        .iter()
        .find(|m| !crate::profile::PERSONAL_MODULES.contains(&m.as_str()))
    {
        return Err(format!("unknown fix {m}"));
    }
    if let Some(a) = s
        .addons
        .iter()
        .find(|a| !crate::addons::IDS.contains(&a.as_str()))
    {
        return Err(format!("unknown add-on {a}"));
    }
    if let Some(e) = s
        .alert_events
        .iter()
        .find(|e| !crate::ui::settings::EVENTS.iter().any(|(k, _)| k == e))
    {
        return Err(format!("unknown alert kind {e}"));
    }
    if !s.alert_channel.is_empty()
        && !crate::ui::settings::CHANNELS
            .iter()
            .any(|(k, _)| *k == s.alert_channel)
    {
        return Err(format!("unknown alert channel {}", s.alert_channel));
    }
    Ok(s)
}

/// The commands for a new server, in order. Nothing here is run by Guard.
#[must_use]
pub fn commands(s: &Spec) -> Vec<String> {
    let mut c = Vec::new();
    for m in &s.modules {
        c.push(format!("sudo guard apply --module {m}"));
    }
    for a in &s.addons {
        c.push(format!("sudo guard addon run install {a}"));
    }
    if s.decoys {
        c.push("sudo guard decoys plant".to_owned());
    }
    if s.fake_ai {
        c.push("sudo guard decoys ai-on".to_owned());
    }
    if !s.speed.is_empty() {
        c.push(format!("sudo guard speed set {}", s.speed));
    }
    c
}

/// Text for the owner: what the file asks for, the commands, and what must be done by hand.
#[must_use]
pub fn plan_text(s: &Spec) -> String {
    let mut t =
        String::from("Steps for a new server, in this order. Guard runs none of them for you:\n");
    let cmds = commands(s);
    if cmds.is_empty() {
        t.push_str("  (nothing was on)\n");
    }
    for (i, c) in cmds.iter().enumerate() {
        t.push_str(&format!("  {}. {c}\n", i + 1));
    }
    t.push_str("\nBy hand, because the file never holds them:\n");
    t.push_str("  - your SSH key and admin user (check the rescue sheet before changing SSH or the firewall);\n");
    if s.alert_channel.is_empty() || s.alert_channel == "none" {
        t.push_str("  - alerts were off.\n");
    } else {
        t.push_str(&format!(
            "  - alerts: choose {} again in Settings and enter its address ({}).\n",
            s.alert_channel,
            s.alert_events.join(", ")
        ));
    }
    t.push_str("Then run: sudo guard check, and compare with sudo guard changes.\n");
    t
}

/// Reads this server's state (needs root for the add-on and decoy files).
fn current() -> Spec {
    let settings = crate::ui::settings::Settings::parse(
        &std::fs::read_to_string(crate::ui::settings::FILE).unwrap_or_default(),
    );
    let on: Vec<String> = crate::check::run_check_on_root(
        Path::new("/"),
        &crate::check::CheckOptions {
            kev: crate::check::kev_options(None, None, false, false, None),
            breakin: false,
        },
    )
    .map(|r| {
        crate::profile::PERSONAL_MODULES
            .iter()
            .filter(|m| {
                let mine: Vec<_> = r
                    .findings
                    .iter()
                    .filter(|f| f.fix_id.as_deref() == Some(**m))
                    .collect();
                !mine.is_empty()
                    && mine
                        .iter()
                        .all(|f| f.status == crate::finding::Status::Pass)
            })
            .map(|m| (*m).to_owned())
            .collect()
    })
    .unwrap_or_default();
    Spec {
        purpose: if settings
            .purpose
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            settings.purpose.clone()
        } else {
            String::new()
        },
        modules: on,
        addons: crate::addons::IDS
            .iter()
            .filter(|id| crate::addons::status(id).state == "installed")
            .map(|s| (*s).to_owned())
            .collect(),
        decoys: std::fs::read_to_string(crate::decoys::INDEX).is_ok_and(|t| !t.trim().is_empty()),
        fake_ai: Path::new(crate::decoys::AI_MARKER).exists(),
        alert_channel: settings.channel.clone(),
        alert_events: settings.events.clone(),
        speed: std::fs::read_to_string(crate::speed::LIMIT_FILE)
            .map(|t| t.trim().to_owned())
            .ok()
            .filter(|t| {
                t.split(' ').count() == 2 && t.chars().all(|c| c.is_ascii_digit() || c == ' ')
            })
            .unwrap_or_default(),
    }
}

/// `guard rebuild export | plan <file>`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["export"] => {
            anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
            print!("{}", render(&current()));
            Ok(0)
        }
        ["plan", file] => {
            let md = std::fs::metadata(file)?;
            anyhow::ensure!(
                md.is_file() && md.len() < 100_000,
                "that is not a guard.toml"
            );
            match parse(&std::fs::read_to_string(file)?) {
                Ok(s) => {
                    print!("{}", plan_text(&s));
                    Ok(0)
                }
                Err(e) => {
                    println!("That file cannot be used: {e}");
                    Ok(1)
                }
            }
        }
        _ => anyhow::bail!("usage: guard rebuild export > guard.toml | plan guard.toml"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> Spec {
        Spec {
            purpose: "web".into(),
            modules: vec!["ssh.server".into(), "firewall.inbound".into()],
            addons: vec!["crowdsec".into(), "aide".into()],
            decoys: true,
            fake_ai: true,
            alert_channel: "ntfy".into(),
            alert_events: vec!["login".into(), "port".into()],
            speed: "30 5".into(),
        }
    }

    #[test]
    fn export_round_trips_and_holds_no_secret() {
        let text = render(&spec());
        assert_eq!(parse(&text).unwrap(), spec());
        for word in ["target", "token", "password", "http"] {
            assert!(!text.to_lowercase().replace("# written by guard rebuild export. it holds no password, key, token or alert address.", "").contains(word), "{word}");
        }
    }

    #[test]
    fn plan_lists_commands_in_order_and_what_stays_manual() {
        let t = plan_text(&spec());
        let a = t.find("apply --module ssh.server").unwrap();
        let b = t.find("addon run install crowdsec").unwrap();
        let c = t.find("decoys plant").unwrap();
        assert!(a < b && b < c);
        assert!(t.contains("speed set 30 5") && t.contains("choose ntfy again in Settings"));
    }

    #[test]
    fn a_hostile_file_is_refused() {
        for bad in [
            "modules = [\"ssh.server; rm -rf /\"]",
            "modules = [\"nope\"]",
            "addons = [\"evil\"]",
            "run = \"x\"",
            "decoys = maybe",
            "purpose = web",
            "speed = \"$(id)\"",
            "alert_channel = \"carrier-pigeon\"",
            "alert_events = [\"login\", \"x y\"]",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert_eq!(parse("# only a comment\n").unwrap(), Spec::default());
        assert!(plan_text(&Spec::default()).contains("nothing was on"));
    }
}

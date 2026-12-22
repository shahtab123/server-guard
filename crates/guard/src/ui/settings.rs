//! Saved UI settings: server purpose and where alerts should go.
//! Written only by the root helper after strict checks; read back through it.

use std::path::Path;

/// Where the helper keeps the file.
pub const FILE: &str = "/etc/guard/ui-settings";

/// Alert events the owner can pick.
pub const EVENTS: &[(&str, &str)] = &[
    ("login", "A new SSH login"),
    ("port", "A new open port"),
    ("disk", "Disk almost full"),
    ("cpu", "CPU stuck high"),
    (
        "webshell",
        "A possible web shell, or new scripts in a web folder",
    ),
    ("decoy", "A decoy file touched, or the fake AI service used"),
    (
        "audit",
        "A program started from /tmp or another folder anyone can write to",
    ),
    (
        "code",
        "A package your project uses has a known vulnerability",
    ),
    ("guardupdate", "A newer version of Guard is available"),
    ("container", "A new container appeared on this server"),
    (
        "anomaly",
        "An unusual program or connection (a reverse shell, a miner, a shell started by the web server)",
    ),
    (
        "fim",
        "A watched file changed (File watch must be started first)",
    ),
    (
        "regress",
        "A protection that was working has stopped working",
    ),
    (
        "digestdaily",
        "A daily report: score, new problems, new open ports, new flaws, changed files, failed logins",
    ),
    (
        "digest",
        "A weekly report with the same things, compared with last week",
    ),
    (
        "speed",
        "A service account running commands at machine speed",
    ),
];

/// Channels alerts can go to.
pub const CHANNELS: &[(&str, &str)] = &[
    ("none", "Off"),
    ("ntfy", "ntfy (phone push)"),
    ("telegram", "Telegram"),
    ("webhook", "Webhook"),
];

/// Everything saved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    /// Key of the chosen server purpose, or empty.
    pub purpose: String,
    /// One of `CHANNELS`.
    pub channel: String,
    /// ntfy or webhook address, or the Telegram bot token.
    pub target: String,
    /// Telegram chat id.
    pub chat: String,
    /// Keys from `EVENTS`.
    pub events: Vec<String>,
}

fn clean(s: &str, max: usize) -> Result<(), String> {
    if s.len() > max || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("A value is too long or has spaces or control characters.".into());
    }
    Ok(())
}

/// The part of an address before the first `/`, `?` or `#` must be an ordinary public name:
/// no user info, no port tricks, no IP numbers, nothing that points at this machine or its network.
fn public_name(rest: &str) -> Result<(), String> {
    let bad = || {
        "Use a normal public web address with a name (not an IP number, localhost or a local name)."
            .to_owned()
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') || authority.starts_with('[') {
        return Err(bad());
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    let last_has_letter = labels
        .last()
        .is_some_and(|l| l.chars().any(|c| c.is_ascii_alphabetic()));
    let internal = host == "localhost"
        || [
            ".local",
            ".localhost",
            ".internal",
            ".lan",
            ".home",
            ".corp",
            ".intranet",
        ]
        .iter()
        .any(|s| host.ends_with(s));
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) || !last_has_letter || internal {
        return Err(bad());
    }
    Ok(())
}

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

impl Settings {
    /// Builds settings from the five helper arguments (`-` means empty), refusing anything odd.
    pub fn from_args(args: &[&str]) -> Result<Self, String> {
        let [purpose, channel, target, chat, events] = args else {
            return Err("refused: wrong number of settings".into());
        };
        let un = |s: &&str| {
            if *s == "-" {
                String::new()
            } else {
                (*s).to_owned()
            }
        };
        let (purpose, channel, target, chat) = (un(purpose), un(channel), un(target), un(chat));
        for v in [&purpose, &channel, &target, &chat] {
            clean(v, 300)?;
        }
        if !purpose.is_empty() && !super::pages::PURPOSES.iter().any(|p| p.key == purpose) {
            return Err("Unknown server purpose.".into());
        }
        if !CHANNELS.iter().any(|(k, _)| *k == channel) {
            return Err("Unknown alert channel.".into());
        }
        match channel.as_str() {
            "ntfy" | "webhook" => {
                let rest = target.strip_prefix("https://").ok_or("The address must start with https:// (plain http would send alerts in the open).")?;
                public_name(rest)?;
            }
            "telegram" => {
                let tok = target.split_once(':').is_some_and(|(a, b)| {
                    is_digits(a)
                        && !b.is_empty()
                        && b.bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
                });
                let chat_ok = is_digits(chat.trim_start_matches('-'));
                if !tok || !chat_ok {
                    return Err(
                        "Telegram needs the bot token (like 123456:ABC...) and the chat number."
                            .into(),
                    );
                }
            }
            _ => {}
        }
        let mut evs = Vec::new();
        for e in events.split(',').filter(|e| !e.is_empty() && *e != "-") {
            if !EVENTS.iter().any(|(k, _)| *k == e) {
                return Err("Unknown alert event.".into());
            }
            if !evs.iter().any(|x| x == e) {
                evs.push(e.to_owned());
            }
        }
        let (target, chat) = if channel == "none" {
            (String::new(), String::new())
        } else {
            (target, chat)
        };
        Ok(Self {
            purpose,
            channel,
            target,
            chat,
            events: evs,
        })
    }

    /// Five helper arguments for these settings.
    #[must_use]
    pub fn to_args(&self) -> [String; 5] {
        let d = |s: &str| {
            if s.is_empty() {
                "-".to_owned()
            } else {
                s.to_owned()
            }
        };
        [
            d(&self.purpose),
            d(&self.channel),
            d(&self.target),
            d(&self.chat),
            d(&self.events.join(",")),
        ]
    }

    /// File text.
    #[must_use]
    pub fn render(&self) -> String {
        format!(
            "purpose={}\nchannel={}\ntarget={}\nchat={}\nevents={}\n",
            self.purpose,
            self.channel,
            self.target,
            self.chat,
            self.events.join(",")
        )
    }

    /// Reads file text; unknown or broken input gives defaults.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let get = |k: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
                .unwrap_or("")
                .to_owned()
        };
        let mut s = Self {
            purpose: get("purpose"),
            channel: get("channel"),
            target: get("target"),
            chat: get("chat"),
            events: get("events")
                .split(',')
                .filter(|e| !e.is_empty())
                .map(str::to_owned)
                .collect(),
        };
        if s.channel.is_empty() {
            s.channel = "none".into();
        }
        s
    }

    /// Target shown with all but the last 4 characters hidden.
    #[must_use]
    pub fn masked_target(&self) -> String {
        if self.target.is_empty() {
            return String::new();
        }
        let tail: String = self
            .target
            .chars()
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("saved, ends in {tail}")
    }
}

/// Writes the file for root: directory 0755, file 0600, replaced atomically.
pub fn save(path: &Path, s: &Settings) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = path.parent().ok_or("bad path")?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755));
    let tmp = dir.join(".ui-settings.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| e.to_string())?;
    f.write_all(s.render().as_bytes())
        .map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_good_and_refuses_bad() {
        let ok = Settings::from_args(&[
            "website",
            "ntfy",
            "https://ntfy.sh/my-topic",
            "-",
            "login,disk",
        ])
        .unwrap();
        assert_eq!(ok.events, ["login", "disk"]);
        assert!(
            Settings::from_args(&["-", "ntfy", "http://ntfy.sh/x", "-", "-"]).is_err(),
            "http refused"
        );
        assert!(
            Settings::from_args(&["-", "webhook", "https://a.b/x y", "-", "-"]).is_err(),
            "space refused"
        );
        for bad in [
            "https://127.0.0.1/x",
            "https://localhost/x",
            "https://10.0.0.5/x",
            "https://[::1]/x",
            "https://u@ntfy.sh/x",
            "https://printer.local/x",
            "https://169.254.169.254/x",
            "https://ntfy/x",
        ] {
            assert!(
                Settings::from_args(&["-", "webhook", bad, "-", "-"]).is_err(),
                "{bad} refused"
            );
        }
        assert!(Settings::from_args(&["-", "telegram", "123:ABC_d-e", "-5001", "login"]).is_ok());
        assert!(Settings::from_args(&["-", "telegram", "nope", "12", "-"]).is_err());
        assert!(
            Settings::from_args(&["evil", "none", "-", "-", "-"]).is_err(),
            "unknown purpose"
        );
        assert!(
            Settings::from_args(&["-", "none", "-", "-", "rm"]).is_err(),
            "unknown event"
        );
        assert!(Settings::from_args(&["-", "none"]).is_err(), "wrong count");
    }

    #[test]
    fn round_trips_through_text_and_hides_secret() {
        let s = Settings::from_args(&["ai", "telegram", "123456:SECRETtoken", "-100200", "port"])
            .unwrap();
        let back = Settings::parse(&s.render());
        assert_eq!(back, s);
        assert!(!back.masked_target().contains("SECRET"));
        assert_eq!(Settings::parse("").channel, "none");
    }
}

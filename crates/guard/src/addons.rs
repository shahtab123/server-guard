//! Add-ons that are installed on request, never bundled in Guard.
//!
//! Each add-on is a small manifest in this file: where it comes from (pinned), the exact steps
//! to install it, and the exact steps to remove it. The same step list is shown to the owner
//! before anything runs and then executed, so what is shown is what happens. Only ids from the
//! list below are accepted; nothing the web page sends is ever run as a command.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::sanitize;

/// Add-ons Guard knows how to install.
pub const IDS: &[&str] = &[
    "crowdsec",
    "aide",
    "caddy",
    "restic",
    "modsecurity",
    "trufflehog",
];
/// The TruffleHog release Guard installs (a separate program, AGPL-3.0, never linked into Guard).
pub const TRUFFLEHOG_VERSION: &str = "3.100.2";
/// Where the add-on puts it.
pub const TRUFFLEHOG_DIR: &str = "/usr/local/lib/guard-trufflehog";
/// The program, which is also the "installed" marker.
pub const TRUFFLEHOG_BIN: &str = "/usr/local/lib/guard-trufflehog/trufflehog";
/// SHA-256 of `trufflehog_3.100.2_linux_amd64.tar.gz`, from the release's own checksums file (checked 2026-12-20).
const TRUFFLEHOG_SHA_AMD64: &str =
    "95768c11ecada399e88df145e9ea00fee3a83f473a63498892b492b168b06ee6";
/// SHA-256 of `trufflehog_3.100.2_linux_arm64.tar.gz`, same source.
const TRUFFLEHOG_SHA_ARM64: &str =
    "50c31206b9a4e8db118b673af3085d5b4d326d73e472219232724bf0a2685a63";
const TRUFFLEHOG_TARBALL: &str = "/var/lib/guard/addons/trufflehog.tar.gz";
/// Where job files, logs and results live.
pub const DIR: &str = "/var/lib/guard/addons";

const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const STEP_LIMIT: Duration = Duration::from_secs(900);
const CROWDSEC_KEY_URL: &str = "https://packagecloud.io/crowdsec/crowdsec/gpgkey";
/// SHA-256 of the CrowdSec repository key (fingerprints 6A89E3C2303A901A889971D3376ED5326E93CD0C
/// and C358C5638A13ACC3A665A9419EB2753BF09DFB77), checked 2026-12-17.
const CROWDSEC_KEY_SHA256: &str =
    "cd5729fe6f95d29efc48f1cfe63e0d4a3088506cf99f3cf74b572c4b70429980";
const CROWDSEC_KEY_FILE: &str = "/usr/share/keyrings/crowdsec.asc";
const CROWDSEC_LIST_FILE: &str = "/etc/apt/sources.list.d/crowdsec_crowdsec.list";
const CROWDSEC_PACKAGES: [&str; 2] = ["crowdsec", "crowdsec-firewall-bouncer-nftables"];

/// What to do with an add-on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Add it.
    Install,
    /// Take it away again.
    Remove,
    /// Move an installed add-on to the newest version its repository offers.
    Update,
    /// Put back the versions that were installed before the last update.
    Rollback,
}

impl Action {
    /// Reads the word used on the command line and in forms.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "install" => Some(Self::Install),
            "remove" => Some(Self::Remove),
            "update" => Some(Self::Update),
            "rollback" => Some(Self::Rollback),
            _ => None,
        }
    }

    /// The word used on the command line and in forms.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Remove => "remove",
            Self::Update => "update",
            Self::Rollback => "rollback",
        }
    }
}

/// File holding `package=version` lines for the versions installed before the last update.
fn prev_file(id: &str) -> PathBuf {
    Path::new(DIR).join(format!("{id}.prev"))
}

/// A package name or version that is safe to hand to apt: letters, digits and `.+-:~` only.
fn apt_word_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+-:~".contains(&b))
}

/// Reads `package=version` lines, keeping only the packages this add-on owns.
#[must_use]
pub fn parse_prev(text: &str, allowed: &[&str]) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let (p, v) = l.trim().split_once('=')?;
            (allowed.contains(&p) && apt_word_ok(v)).then(|| format!("{p}={v}"))
        })
        .collect()
}

/// This server's distribution.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Os {
    /// `debian`, `ubuntu`, ...
    pub id: String,
    /// `bookworm`, `noble`, ...
    pub codename: String,
    /// Printable name.
    pub pretty: String,
}

/// Reads `/etc/os-release` text.
#[must_use]
pub fn parse_os_release(text: &str) -> Os {
    let mut os = Os::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim().trim_matches('"').to_owned();
        match k {
            "ID" => os.id = v,
            "VERSION_CODENAME" => os.codename = v,
            "PRETTY_NAME" => os.pretty = sanitize::clean(&v),
            _ => {}
        }
    }
    os
}

/// One thing the installer does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Fetch an https file and refuse it unless its SHA-256 matches.
    Download {
        url: String,
        dest: String,
        sha256: String,
    },
    /// Write a small text file.
    Write { path: String, content: String },
    /// Run a program with fixed arguments.
    Run { prog: String, args: Vec<String> },
    /// Delete a file.
    Remove { path: String },
    /// Run a program again and again until it succeeds, for at most `secs` seconds.
    WaitFor {
        prog: String,
        args: Vec<String>,
        secs: u64,
    },
}

impl Step {
    fn describe(&self) -> String {
        match self {
            Self::Download { url, dest, sha256 } => {
                format!("Download {url} to {dest}, and stop unless its SHA-256 is {sha256}")
            }
            Self::Write { path, content } => {
                format!("Write {path} containing: {}", content.trim_end())
            }
            Self::Run { prog, args } => format!("Run: {prog} {}", args.join(" ")),
            Self::Remove { path } => format!("Delete {path}"),
            Self::WaitFor { prog, args, secs } => format!(
                "Wait up to {secs} seconds until this succeeds: {prog} {}",
                args.join(" ")
            ),
        }
    }
}

fn apt(args: &[&str]) -> Step {
    let mut v = vec![
        "-o".to_owned(),
        "DPkg::Lock::Timeout=120".to_owned(),
        "-o".to_owned(),
        "Dpkg::Options::=--force-confold".to_owned(),
    ];
    v.extend(args.iter().map(|s| (*s).to_owned()));
    Step::Run {
        prog: "apt-get".into(),
        args: v,
    }
}

/// Add-on facts shown to the owner.
pub struct Info {
    /// Display name.
    pub name: &'static str,
    /// Where it comes from.
    pub source: &'static str,
    /// Plain warning about what could go wrong, and how to recover.
    pub risks: &'static str,
}

/// Facts about an add-on, if Guard knows it.
#[must_use]
pub fn info(id: &str) -> Option<Info> {
    match id {
        "crowdsec" => Some(Info {
            name: "CrowdSec shared attacker blocklist",
            source: "CrowdSec's own package repository at packagecloud.io (key pinned by Guard), plus its firewall blocker for nftables",
            risks: "CrowdSec can block an address that attacks this server, including yours if your login fails many times. \
It downloads about 90 MB and needs about 370 MB of disk. It installs a background service and a firewall blocker. \
If you get blocked, open your hosting provider's web console and run: sudo cscli decisions delete --all",
        }),
        "aide" => Some(Info {
            name: "File change check (AIDE)",
            source: "your distribution's own package archive (nothing is added to your package sources)",
            risks: "AIDE takes a snapshot of your system files and later tells you which ones changed. It only reports and never changes a file. \
The first snapshot reads the whole disk and can take several minutes of heavy disk use. Install it only while you believe the server is clean: \
whatever is there now counts as normal. Ordinary updates will show up as changes until you press Accept changes.",
        }),
        "caddy" => Some(Info {
            name: "Easy HTTPS (Caddy)",
            source: "your distribution's own package archive (nothing is added to your package sources)",
            risks: "Caddy listens on ports 80 and 443 and gets a free certificate for each name you add, then passes visitors to your app on this server. \
The name must already point to this server in DNS and the firewall must allow ports 80 and 443, or the certificate cannot be issued. \
Guard replaces the default Caddy web page with an empty setup so nothing is shown until you add a site.",
        }),
        "restic" => Some(Info {
            name: "Encrypted backups (restic)",
            source: "your distribution's own package archive (nothing is added to your package sources)",
            risks: "restic makes encrypted, de-duplicated backups to a folder on this machine, such as a second disk or a mounted share. Nothing is sent anywhere else. \
The backups are only as safe as the place they are stored: a backup folder on the same disk does not protect you from a dead disk or from someone who gets full control of this server. \
Guard keeps the password in a root-only file; keep a copy of it away from this server, because without it the backups cannot be read.",
        }),
        "modsecurity" => Some(Info {
            name: "Web firewall for Apache (ModSecurity with the OWASP rules)",
            source: "your distribution's own package archive (nothing is added to your package sources)",
            risks: "ModSecurity looks at every request to your Apache websites and the OWASP core rules recognise common attacks such as SQL injection and cross-site scripting. \
It starts in detect-only mode: attacks are written to a log and nothing is blocked, so your site keeps working. After a week of watching, you can switch to blocking on the Web firewall page. \
Blocking can stop a real visitor or a real feature, such as an admin page that sends HTML, so look at what it would have blocked first. \
It works with Apache only and needs Apache to be installed already; Guard never installs a web server for you. It adds some delay to each request and uses more memory. \
If a site breaks, go back to detect-only on the Web firewall page, or run: sudo guard webfw detect",
        }),
        "trufflehog" => Some(Info {
            name: "Leaked-key scan (TruffleHog)",
            source: "the official TruffleHog release on GitHub (trufflesecurity/trufflehog), one pinned version, checked against a SHA-256 that Guard carries",
            risks: "TruffleHog looks through folders you pick for passwords and keys that were left in files, such as .env files and old backups. It is a separate program under the AGPL-3.0 licence, made by Truffle Security; Guard only runs it and reads its answer. \
The download is about 37 MB and it takes about 100 MB on disk. A scan reads many files and can use a lot of disk and CPU for a few minutes. \
By default a scan runs as an unprivileged user with no network at all, so no key can leave this server; files only their owner can read are skipped unless you allow root. \
Guard never shows or saves a key it finds: only the kind of key, the file and the line. Live-key checking is a separate option that sends each key to its provider, and it is refused in offline mode.",
        }),
        _ => None,
    }
}

/// The exact steps for an add-on on this server, or why it cannot be done here.
pub fn steps(id: &str, action: Action, os: &Os) -> Result<Vec<Step>, String> {
    let installed = Path::new(installed_marker(id)).exists();
    let prev = parse_prev(
        &std::fs::read_to_string(prev_file(id)).unwrap_or_default(),
        &CROWDSEC_PACKAGES,
    );
    steps_with(id, action, os, installed, &prev)
}

/// Same as `steps`, with the machine's state passed in.
pub fn steps_with(
    id: &str,
    action: Action,
    os: &Os,
    installed: bool,
    prev: &[String],
) -> Result<Vec<Step>, String> {
    match id {
        "crowdsec" => {
            let (family, suite) = match (os.id.as_str(), os.codename.as_str()) {
                ("debian", "bookworm") => ("debian", "bookworm"),
                // CrowdSec has no Debian 13 repository of its own; its generic one works on any distribution.
                ("debian", "trixie") => ("any", "any"),
                ("ubuntu", c @ ("jammy" | "noble")) => ("ubuntu", c),
                _ => {
                    return Err(format!(
                        "Guard installs CrowdSec on Debian 12 or 13 and Ubuntu 22.04 or 24.04. This server is {}.",
                        if os.pretty.is_empty() {
                            "not recognised"
                        } else {
                            &os.pretty
                        }
                    ));
                }
            };
            if matches!(action, Action::Update | Action::Rollback) && !installed {
                return Err("CrowdSec is not installed, so there is nothing to update.".into());
            }
            Ok(match action {
                Action::Update => vec![
                    apt(&["update"]),
                    apt(&[
                        "install",
                        "-y",
                        "--only-upgrade",
                        CROWDSEC_PACKAGES[0],
                        CROWDSEC_PACKAGES[1],
                    ]),
                    Step::Run {
                        prog: "systemctl".into(),
                        args: vec!["restart".into(), "crowdsec".into()],
                    },
                    Step::WaitFor {
                        prog: "cscli".into(),
                        args: vec!["lapi".into(), "status".into()],
                        secs: 90,
                    },
                    Step::Run {
                        prog: "systemctl".into(),
                        args: vec!["restart".into(), "crowdsec-firewall-bouncer".into()],
                    },
                ],
                Action::Rollback => {
                    if prev.len() != CROWDSEC_PACKAGES.len() {
                        return Err("No earlier version is recorded. Guard keeps it only after an update it ran itself.".into());
                    }
                    let mut args = vec!["install", "-y", "--allow-downgrades"];
                    args.extend(prev.iter().map(String::as_str));
                    vec![
                        apt(&args),
                        Step::Run {
                            prog: "systemctl".into(),
                            args: vec!["restart".into(), "crowdsec".into()],
                        },
                        Step::WaitFor {
                            prog: "cscli".into(),
                            args: vec!["lapi".into(), "status".into()],
                            secs: 90,
                        },
                        Step::Run {
                            prog: "systemctl".into(),
                            args: vec!["restart".into(), "crowdsec-firewall-bouncer".into()],
                        },
                    ]
                }
                Action::Install => {
                    vec![
                        Step::Download {
                            url: CROWDSEC_KEY_URL.into(),
                            dest: CROWDSEC_KEY_FILE.into(),
                            sha256: CROWDSEC_KEY_SHA256.into(),
                        },
                        Step::Write {
                            path: CROWDSEC_LIST_FILE.into(),
                            content: format!(
                                "deb [signed-by={CROWDSEC_KEY_FILE}] https://packagecloud.io/crowdsec/crowdsec/{family}/ {suite} main\n"
                            ),
                        },
                        apt(&["update"]),
                        // CrowdSec first: the blocker asks it for a key while it is being set up.
                        apt(&["install", "-y", CROWDSEC_PACKAGES[0]]),
                        Step::Run {
                            prog: "systemctl".into(),
                            args: vec!["enable".into(), "--now".into(), "crowdsec".into()],
                        },
                        Step::WaitFor {
                            prog: "cscli".into(),
                            args: vec!["lapi".into(), "status".into()],
                            secs: 90,
                        },
                        apt(&["install", "-y", CROWDSEC_PACKAGES[1]]),
                        Step::Run {
                            prog: "systemctl".into(),
                            args: vec!["restart".into(), "crowdsec-firewall-bouncer".into()],
                        },
                    ]
                }
                Action::Remove => {
                    let mut rm = vec!["remove", "--purge", "-y"];
                    rm.extend(CROWDSEC_PACKAGES);
                    vec![
                        apt(&rm),
                        Step::Remove {
                            path: CROWDSEC_LIST_FILE.into(),
                        },
                        Step::Remove {
                            path: CROWDSEC_KEY_FILE.into(),
                        },
                        apt(&["update"]),
                    ]
                }
            })
        }
        "aide" => {
            if !matches!(os.id.as_str(), "debian" | "ubuntu") {
                return Err(format!(
                    "Guard installs AIDE on Debian and Ubuntu. This server is {}.",
                    if os.pretty.is_empty() {
                        "not recognised"
                    } else {
                        &os.pretty
                    }
                ));
            }
            Ok(match action {
                Action::Install => vec![
                    apt(&["update"]),
                    apt(&["install", "-y", "aide"]),
                    Step::Write { path: "/etc/aide/aide.conf.d/99_guard_ignore".into(), content: "# Written by Guard: its own job files and AIDE's own logs change all the time and are not a sign of a break-in.\n!/var/lib/guard/addons\n!/var/log\n!/var/lib/aide\n!/var/cache/apt\n".into() },
                    Step::Run { prog: "aideinit".into(), args: vec!["-y".into(), "-f".into()] },
                ],
                Action::Remove => vec![apt(&["remove", "--purge", "-y", "aide", "aide-common"]), Step::Remove { path: "/etc/aide/aide.conf.d/99_guard_ignore".into() }],
                Action::Update | Action::Rollback => return Err("AIDE comes from your distribution, so it updates with your normal system updates.".into()),
            })
        }
        "caddy" => {
            let ok = matches!(
                (os.id.as_str(), os.codename.as_str()),
                ("debian", "bookworm" | "trixie") | ("ubuntu", "noble")
            );
            if !ok {
                return Err(format!(
                    "Guard installs Easy HTTPS on Debian 12 or 13 and Ubuntu 24.04. This server is {}.",
                    if os.pretty.is_empty() {
                        "not recognised"
                    } else {
                        &os.pretty
                    }
                ));
            }
            Ok(match action {
                Action::Install => vec![
                    apt(&["update"]),
                    apt(&["install", "-y", "caddy"]),
                    Step::Run { prog: "mkdir".into(), args: vec!["-p".into(), "/etc/caddy/conf.d".into()] },
                    Step::Write { path: "/etc/caddy/Caddyfile".into(), content: "# Managed by Guard. Sites live in /etc/caddy/conf.d (guard https add ...).\nimport /etc/caddy/conf.d/*\n".into() },
                    Step::Run { prog: "systemctl".into(), args: vec!["restart".into(), "caddy".into()] },
                ],
                Action::Remove => vec![apt(&["remove", "--purge", "-y", "caddy"])],
                Action::Update | Action::Rollback => return Err("Caddy comes from your distribution, so it updates with your normal system updates.".into()),
            })
        }
        "restic" => {
            let ok = matches!(
                (os.id.as_str(), os.codename.as_str()),
                ("debian", "bookworm" | "trixie") | ("ubuntu", "jammy" | "noble")
            );
            if !ok {
                return Err(format!(
                    "Guard installs backups on Debian 12 or 13 and Ubuntu 22.04 or 24.04. This server is {}.",
                    if os.pretty.is_empty() {
                        "not recognised"
                    } else {
                        &os.pretty
                    }
                ));
            }
            Ok(match action {
                Action::Install => vec![apt(&["update"]), apt(&["install", "-y", "restic"])],
                Action::Remove => vec![apt(&["remove", "--purge", "-y", "restic"])],
                Action::Update | Action::Rollback => return Err("restic comes from your distribution, so it updates with your normal system updates.".into()),
            })
        }
        "modsecurity" => {
            let ok = matches!(
                (os.id.as_str(), os.codename.as_str()),
                ("debian", "bookworm" | "trixie") | ("ubuntu", "jammy" | "noble")
            );
            if !ok {
                return Err(format!(
                    "Guard installs the web firewall on Debian 12 or 13 and Ubuntu 22.04 or 24.04. This server is {}.",
                    if os.pretty.is_empty() {
                        "not recognised"
                    } else {
                        &os.pretty
                    }
                ));
            }
            modsecurity_steps(action, Path::new("/usr/sbin/apache2").exists())
        }
        "trufflehog" => {
            let ok = matches!(
                (os.id.as_str(), os.codename.as_str()),
                ("debian", "bookworm" | "trixie") | ("ubuntu", "jammy" | "noble")
            );
            if !ok {
                return Err(format!(
                    "Guard installs the leaked-key scan on Debian 12 or 13 and Ubuntu 22.04 or 24.04. This server is {}.",
                    if os.pretty.is_empty() {
                        "not recognised"
                    } else {
                        &os.pretty
                    }
                ));
            }
            trufflehog_steps(action, std::env::consts::ARCH)
        }
        _ => Err("Guard does not know that add-on.".into()),
    }
}

/// The text the owner reviews. The plan hash is taken over exactly this text.
pub fn plan_text(id: &str, action: Action, os: &Os) -> Result<String, String> {
    let info = info(id).ok_or("Guard does not know that add-on.")?;
    let steps = steps(id, action, os)?;
    let mut t = format!(
        "{} {}\nSource: {}\nThis server: {}\n\nExactly what will run, in this order:\n",
        match action {
            Action::Install => "Install",
            Action::Remove => "Remove",
            Action::Update => "Update",
            Action::Rollback => "Go back to the earlier version of",
        },
        info.name,
        info.source,
        if os.pretty.is_empty() {
            "unknown"
        } else {
            &os.pretty
        },
    );
    for (n, s) in steps.iter().enumerate() {
        t.push_str(&format!("{}. {}\n", n + 1, s.describe()));
    }
    if action == Action::Install {
        t.push_str(&format!("\nWhat might break: {}\n", info.risks));
    }
    Ok(t)
}

fn find_tool(name: &str) -> Option<PathBuf> {
    SAFE_PATH
        .split(':')
        .map(|d| Path::new(d).join(name))
        .find(|p| p.exists())
}

fn log(file: &mut std::fs::File, line: &str) {
    let _ = writeln!(file, "{line}");
}

fn run_program(prog: &str, args: &[String], logf: &std::fs::File) -> Result<(), String> {
    let path = find_tool(prog).ok_or_else(|| format!("{prog} is not installed on this server"))?;
    let mut child = Command::new(path)
        .args(args)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(logf.try_clone().map_err(|e| e.to_string())?)
        .stderr(logf.try_clone().map_err(|e| e.to_string())?)
        .spawn()
        .map_err(|e| format!("could not run {prog}: {e}"))?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(s)) if s.success() => return Ok(()),
            Ok(Some(s)) => return Err(format!("{prog} failed (exit {})", s.code().unwrap_or(-1))),
            Ok(None) => {}
            Err(e) => return Err(e.to_string()),
        }
        if started.elapsed() > STEP_LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{prog} took too long and was stopped"));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn sha256_of(path: &Path) -> Result<String, String> {
    let tool = find_tool("sha256sum").ok_or("sha256sum is not installed")?;
    let out = Command::new(tool)
        .arg(path)
        .env_clear()
        .output()
        .map_err(|e| e.to_string())?;
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .map(str::to_owned)
        .ok_or_else(|| "could not read the file's checksum".into())
}

fn write_file(path: &Path, text: &str, mode: u32) -> std::io::Result<()> {
    let tmp = path.with_extension("guard-tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    f.write_all(text.as_bytes())?;
    std::fs::rename(tmp, path)
}

fn do_step(step: &Step, logf: &std::fs::File) -> Result<(), String> {
    match step {
        Step::Download { url, dest, sha256 } => {
            if let Some(m) = crate::offline::refusal("download anything") {
                return Err(m);
            }
            let curl = find_tool("curl")
                .ok_or("curl is not installed. Install it with: apt install curl")?;
            let tmp = format!("{dest}.guard-tmp");
            let _ = std::fs::remove_file(&tmp);
            let out = Command::new(curl)
                .args([
                    "--silent",
                    "--show-error",
                    "--fail",
                    "--location",
                    "--max-redirs",
                    "5",
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "--tlsv1.2",
                    "--max-time",
                    "60",
                    "-o",
                    &tmp,
                    url,
                ])
                .env_clear()
                .env("PATH", SAFE_PATH)
                .stdin(Stdio::null())
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                let _ = std::fs::remove_file(&tmp);
                return Err(format!(
                    "download failed: {}",
                    sanitize::clean(
                        String::from_utf8_lossy(&out.stderr)
                            .lines()
                            .next()
                            .unwrap_or("")
                    )
                ));
            }
            let got = sha256_of(Path::new(&tmp))?;
            if got != *sha256 {
                let _ = std::fs::remove_file(&tmp);
                return Err(format!(
                    "the downloaded file does not match the checksum Guard expects (got {got}); nothing was installed"
                ));
            }
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))
                .map_err(|e| e.to_string())?;
            std::fs::rename(&tmp, dest).map_err(|e| e.to_string())
        }
        Step::Write { path, content } => {
            write_file(Path::new(path), content, 0o644).map_err(|e| e.to_string())
        }
        Step::Run { prog, args } => run_program(prog, args, logf),
        Step::WaitFor { prog, args, secs } => {
            let started = Instant::now();
            loop {
                if run_program(prog, args, logf).is_ok() {
                    return Ok(());
                }
                if started.elapsed() > Duration::from_secs(*secs) {
                    return Err(format!("{prog} did not succeed within {secs} seconds"));
                }
                std::thread::sleep(Duration::from_secs(3));
            }
        }
        Step::Remove { path } => match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        },
    }
}

fn job_path(id: &str) -> PathBuf {
    Path::new(DIR).join(format!("{id}.job"))
}
fn log_path(id: &str) -> PathBuf {
    Path::new(DIR).join(format!("{id}.log"))
}
fn result_path(id: &str) -> PathBuf {
    Path::new(DIR).join(format!("{id}.result"))
}

fn prog_step(prog: &str, args: &[&str]) -> Step {
    Step::Run {
        prog: prog.into(),
        args: args.iter().map(|s| (*s).to_owned()).collect(),
    }
}

/// The web firewall steps. `apache` is whether Apache is already installed: Guard will not install a web server.
fn modsecurity_steps(action: Action, apache: bool) -> Result<Vec<Step>, String> {
    match action {
        Action::Install => {
            if !apache {
                return Err("The web firewall protects Apache websites and Apache is not installed here. Guard does not install a web server for you. (Servers that use nginx are not supported yet.)".into());
            }
            Ok(vec![
                apt(&["update"]),
                apt(&["install", "-y", "libapache2-mod-security2", "modsecurity-crs"]),
                prog_step("cp", &["-n", "/etc/modsecurity/modsecurity.conf-recommended", "/etc/modsecurity/modsecurity.conf"]),
                prog_step("sed", &["-i", "s/^SecRuleEngine .*/SecRuleEngine DetectionOnly/", "/etc/modsecurity/modsecurity.conf"]),
                prog_step("a2enmod", &["security2"]),
                prog_step("apache2ctl", &["configtest"]),
                prog_step("systemctl", &["reload", "apache2"]),
            ])
        }
        Action::Remove => Ok(vec![
            prog_step("a2dismod", &["security2"]),
            apt(&["remove", "--purge", "-y", "libapache2-mod-security2", "modsecurity-crs"]),
            prog_step("apache2ctl", &["configtest"]),
            prog_step("systemctl", &["reload", "apache2"]),
        ]),
        Action::Update | Action::Rollback => Err("The web firewall comes from your distribution, so it updates with your normal system updates.".into()),
    }
}

/// The leaked-key scan steps for a CPU type (`x86_64` or `aarch64`).
fn trufflehog_steps(action: Action, arch: &str) -> Result<Vec<Step>, String> {
    match action {
        Action::Install => {
            let (name, sha) = match arch {
                "x86_64" => ("amd64", TRUFFLEHOG_SHA_AMD64),
                "aarch64" => ("arm64", TRUFFLEHOG_SHA_ARM64),
                _ => return Err(format!("Guard has no TruffleHog download for the {arch} processor.")),
            };
            Ok(vec![
                Step::Download {
                    url: format!("https://github.com/trufflesecurity/trufflehog/releases/download/v{TRUFFLEHOG_VERSION}/trufflehog_{TRUFFLEHOG_VERSION}_linux_{name}.tar.gz"),
                    dest: TRUFFLEHOG_TARBALL.into(),
                    sha256: sha.into(),
                },
                prog_step("mkdir", &["-p", TRUFFLEHOG_DIR]),
                prog_step("tar", &["--no-same-owner", "-xzf", TRUFFLEHOG_TARBALL, "-C", TRUFFLEHOG_DIR, "trufflehog", "LICENSE"]),
                prog_step("chmod", &["0755", TRUFFLEHOG_DIR, TRUFFLEHOG_BIN]),
                Step::Remove { path: TRUFFLEHOG_TARBALL.into() },
                prog_step(TRUFFLEHOG_BIN, &["--version"]),
            ])
        }
        Action::Remove => Ok(vec![prog_step("rm", &["-rf", TRUFFLEHOG_DIR])]),
        Action::Update | Action::Rollback => Err("The leaked-key scan uses one exact TruffleHog version that Guard has checked. A newer Guard release moves it forward.".into()),
    }
}

fn pid_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

/// Where each add-on leaves a file once it is installed.
fn installed_marker(id: &str) -> &'static str {
    match id {
        "crowdsec" => "/usr/bin/cscli",
        "aide" => "/usr/bin/aide",
        "caddy" => "/usr/bin/caddy",
        "restic" => "/usr/bin/restic",
        "modsecurity" => "/usr/lib/apache2/modules/mod_security2.so",
        "trufflehog" => TRUFFLEHOG_BIN,
        _ => "/nonexistent",
    }
}

/// What the UI needs to draw an add-on row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct View {
    /// `absent`, `installed`, `working` or `unsupported`.
    pub state: String,
    /// `install` or `remove` while working.
    pub action: String,
    /// Failure or explanation, if any.
    pub msg: String,
    /// Last lines of the job log.
    pub log: String,
}

fn tail(path: &Path, lines: usize) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(lines)..]
        .iter()
        .map(|l| sanitize::clean(l))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Current state of an add-on, from files in `dir`.
#[must_use]
pub fn status_in(dir: &Path, id: &str, installed: bool, systemd: bool, os: &Os) -> View {
    let mut v = View {
        log: tail(&dir.join(format!("{id}.log")), 14),
        ..View::default()
    };
    if let Some((pid, action)) = std::fs::read_to_string(dir.join(format!("{id}.job")))
        .ok()
        .and_then(|t| {
            let mut it = t.split_whitespace();
            Some((it.next()?.parse::<u32>().ok()?, it.next()?.to_owned()))
        })
        && pid_alive(pid)
    {
        v.state = "working".into();
        v.action = action;
        return v;
    }
    v.msg = std::fs::read_to_string(dir.join(format!("{id}.result")))
        .ok()
        .filter(|t| t.starts_with("failed"))
        .map(|t| sanitize::clean(t.trim()))
        .unwrap_or_default();
    if v.msg.starts_with("failed") {
        v.state = "failed".into();
        v.action = if installed {
            "remove".into()
        } else {
            String::new()
        };
    } else if installed {
        v.state = "installed".into();
    } else if !systemd && id != "trufflehog" {
        v.state = "unsupported".into();
        v.msg = "This server does not run systemd (a container, for example). The add-on's services need it.".into();
    } else if let Err(e) = steps(id, Action::Install, os) {
        v.state = "unsupported".into();
        v.msg = e;
    } else {
        v.state = "absent".into();
    }
    v
}

/// Current state on this server.
#[must_use]
pub fn status(id: &str) -> View {
    let os = parse_os_release(&std::fs::read_to_string("/etc/os-release").unwrap_or_default());
    status_in(
        Path::new(DIR),
        id,
        Path::new(installed_marker(id)).exists(),
        Path::new("/run/systemd/system").exists(),
        &os,
    )
}

/// Where finished add-on jobs are listed, one line each.
pub const HISTORY_FILE: &str = "/var/lib/guard/addons/history.log";

/// One history line for a finished job.
#[must_use]
pub fn history_line(unix: u64, id: &str, action: Action, outcome: &Result<(), String>) -> String {
    let what = match outcome {
        Ok(()) => "done".to_owned(),
        Err(e) => format!(
            "failed ({})",
            e.lines()
                .next()
                .unwrap_or("")
                .chars()
                .take(120)
                .collect::<String>()
        ),
    };
    format!(
        "{}  {} {id}: {what}",
        crate::rescue::format_unix(unix),
        action.word()
    )
}

/// Adds a finished job to the history file (root only; a write error is ignored).
fn record_history(id: &str, action: Action, outcome: &Result<(), String>) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let line = history_line(now, id, action, outcome);
    crate::chain::append(Path::new(HISTORY_FILE), &line);
}

/// The last add-on changes, newest first, from the history file text.
#[must_use]
pub fn history_text(file: &str, max: usize) -> String {
    file.lines()
        .rev()
        .filter(|l| !l.trim().is_empty())
        .take(max)
        .map(|l| crate::chain::plain(l).to_owned())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Runs the add-on job to the end. Writes a log and a result file. Needs root.
pub fn run(id: &str, action: Action) -> anyhow::Result<u8> {
    if !crate::root::running_as_root() {
        anyhow::bail!("this needs sudo");
    }
    if action != Action::Remove
        && let Some(m) = crate::offline::refusal("download or update an add-on")
    {
        println!("{m}");
        return Ok(1);
    }
    let os = parse_os_release(&std::fs::read_to_string("/etc/os-release").unwrap_or_default());
    let plan = steps(id, action, &os).map_err(anyhow::Error::msg)?;
    if action != Action::Remove && id != "trufflehog" && !Path::new("/run/systemd/system").exists()
    {
        anyhow::bail!(
            "this server does not run systemd (a container, for example), so the add-on's services cannot start"
        );
    }
    std::fs::create_dir_all(DIR)?;
    std::fs::set_permissions(DIR, std::fs::Permissions::from_mode(0o700))?;
    // One job per add-on at a time.
    if let Some(pid) = std::fs::read_to_string(job_path(id))
        .ok()
        .and_then(|t| t.split_whitespace().next()?.parse::<u32>().ok())
        && pid_alive(pid)
        && pid != std::process::id()
    {
        anyhow::bail!("that add-on is already being changed");
    }
    write_file(
        &job_path(id),
        &format!("{} {}\n", std::process::id(), action.word()),
        0o600,
    )?;
    let _ = std::fs::remove_file(result_path(id));
    let mut logf = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(log_path(id))?;
    log(&mut logf, &format!("{} {id}", action.word()));
    let mut outcome = Ok(());
    if action == Action::Update {
        // Remember what is installed now, so the owner can go back.
        let versions = crate::updates::installed_versions(&CROWDSEC_PACKAGES);
        if versions.len() == CROWDSEC_PACKAGES.len() {
            write_file(&prev_file(id), &versions.join("\n"), 0o600)?;
        }
    }
    for (n, step) in plan.iter().enumerate() {
        log(&mut logf, &format!("step {}: {}", n + 1, step.describe()));
        let rw = std::fs::OpenOptions::new()
            .append(true)
            .open(log_path(id))?;
        if let Err(e) = do_step(step, &rw) {
            log(&mut logf, &format!("FAILED: {e}"));
            if let Step::Run { prog, args } = step
                && prog == "systemctl"
                && let Some(svc) = args.last()
            {
                log(&mut logf, &format!("--- journal of {svc}"));
                let _ = run_program(
                    "journalctl",
                    &[
                        "-u".into(),
                        svc.clone(),
                        "--no-pager".into(),
                        "-n".into(),
                        "25".into(),
                    ],
                    &rw,
                );
            }
            outcome = Err(e);
            break;
        }
    }
    let _ = std::fs::remove_file(job_path(id));
    record_history(id, action, &outcome);
    match outcome {
        Ok(()) => {
            if action == Action::Rollback || action == Action::Remove {
                let _ = std::fs::remove_file(prev_file(id));
            }
            write_file(&result_path(id), "ok\n", 0o600)?;
            log(&mut logf, "done");
            Ok(0)
        }
        Err(e) => {
            write_file(&result_path(id), &format!("failed: {e}\n"), 0o600)?;
            Ok(1)
        }
    }
}

/// One blocked address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// The blocked address.
    pub ip: String,
    /// Why, in CrowdSec's words (cleaned).
    pub reason: String,
    /// How long the block lasts.
    pub duration: String,
}

/// Reads `cscli decisions list -o json` text. Anything unexpected is skipped; text is cleaned.
#[must_use]
pub fn parse_decisions(json: &str) -> Vec<Block> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut take = |d: &serde_json::Value| {
        let get = |k: &str| d.get(k).and_then(|x| x.as_str()).unwrap_or("");
        let ip = get("value");
        if ip.parse::<std::net::IpAddr>().is_ok() && out.len() < 200 {
            out.push(Block {
                ip: ip.to_owned(),
                reason: sanitize::clean(get("scenario")).chars().take(80).collect(),
                duration: sanitize::clean(get("duration")).chars().take(20).collect(),
            });
        }
    };
    for entry in v.as_array().map(Vec::as_slice).unwrap_or_default() {
        if let Some(ds) = entry.get("decisions").and_then(|d| d.as_array()) {
            ds.iter().for_each(&mut take);
        } else {
            take(entry);
        }
    }
    out
}

const AIDE_CONF: &str = "/etc/aide/aide.conf";

/// Runs AIDE with its output in a private file (a pipe could fill up); returns its exit code and the text.
fn run_aide(args: &[&str], secs: u64) -> anyhow::Result<(i32, String)> {
    let aide = find_tool("aide").ok_or_else(|| anyhow::anyhow!("AIDE is not installed"))?;
    std::fs::create_dir_all(DIR)?;
    std::fs::set_permissions(DIR, std::fs::Permissions::from_mode(0o700))?;
    let out = Path::new(DIR).join("aide.out");
    let f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&out)?;
    let mut child = Command::new(aide)
        .args(["--config", AIDE_CONF])
        .args(args)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(f.try_clone()?)
        .stderr(f)
        .spawn()?;
    let started = Instant::now();
    let code = loop {
        if let Some(s) = child.try_wait()? {
            break s.code().unwrap_or(-1);
        }
        if started.elapsed() > Duration::from_secs(secs) {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("AIDE took too long and was stopped");
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let text = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    Ok((code, text))
}

/// Turns AIDE's exit code and report into a short, cleaned text for the owner.
#[must_use]
pub fn aide_summary(code: i32, report: &str) -> String {
    let head = match code {
        0 => "No file changed since the snapshot.".to_owned(),
        1..=7 => "Some files changed since the snapshot. Changes you made yourself or that came from updates are normal.".to_owned(),
        n => format!("AIDE could not finish its check (exit {n})."),
    };
    let lines: Vec<String> = report
        .lines()
        .filter(|l| !l.trim().is_empty())
        .take(60)
        .map(sanitize::clean)
        .collect();
    format!("{head}\n\n{}", lines.join("\n"))
}

/// `guard addon data aide`: checks the files now. Can take a few minutes.
fn aide_check() -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let (code, text) = run_aide(&["--check"], 1500)?;
    println!("{}", aide_summary(code, &text));
    Ok(0)
}

/// `guard addon accept aide`: today's state becomes the new normal.
fn aide_accept() -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let (code, _) = run_aide(&["--update"], 1500)?;
    anyhow::ensure!(
        (0..=7).contains(&code),
        "AIDE could not make the new snapshot (exit {code})"
    );
    let new = Path::new("/var/lib/aide/aide.db.new");
    let cur = Path::new("/var/lib/aide/aide.db");
    anyhow::ensure!(new.is_file(), "AIDE did not write a new snapshot");
    std::fs::copy(new, cur)?;
    let _ = std::fs::remove_file(new);
    println!("Done. Today's files are now the normal state.");
    Ok(0)
}

/// `guard addon data crowdsec`: the block list as CrowdSec reports it.
pub fn data(id: &str) -> anyhow::Result<u8> {
    if id == "aide" {
        return aide_check();
    }
    anyhow::ensure!(id == "crowdsec", "no data for that add-on");
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let cscli = find_tool("cscli").ok_or_else(|| anyhow::anyhow!("CrowdSec is not installed"))?;
    let mut child = Command::new(cscli)
        .args(["decisions", "list", "-o", "json", "--limit", "200"])
        .env_clear()
        .env("PATH", SAFE_PATH)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let started = Instant::now();
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if started.elapsed() > Duration::from_secs(15) {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("CrowdSec did not answer in time (is its service running?)");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut text = String::new();
    std::io::Read::read_to_string(
        &mut child
            .stdout
            .take()
            .ok_or_else(|| anyhow::anyhow!("no output"))?,
        &mut text,
    )?;
    print!("{text}");
    Ok(0)
}

/// `guard addon unblock crowdsec <ip>`: lifts a block. Only a real IP address is accepted.
pub fn unblock(id: &str, ip: &str) -> anyhow::Result<u8> {
    anyhow::ensure!(id == "crowdsec", "no such add-on");
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let ip: std::net::IpAddr = ip
        .parse()
        .map_err(|_| anyhow::anyhow!("that is not an IP address"))?;
    let cscli = find_tool("cscli").ok_or_else(|| anyhow::anyhow!("CrowdSec is not installed"))?;
    let out = Command::new(cscli)
        .args(["decisions", "delete", "--ip", &ip.to_string()])
        .env_clear()
        .env("PATH", SAFE_PATH)
        .stdin(Stdio::null())
        .output()?;
    anyhow::ensure!(out.status.success(), "CrowdSec could not lift that block");
    println!("Lifted the block on {ip}.");
    Ok(0)
}

/// `guard addon ...`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let os = || parse_os_release(&std::fs::read_to_string("/etc/os-release").unwrap_or_default());
    let act = |w: &str| {
        Action::parse(w).ok_or_else(|| anyhow::anyhow!("action must be install or remove"))
    };
    match a.as_slice() {
        ["plan", w, id] => {
            println!(
                "{}",
                plan_text(id, act(w)?, &os()).map_err(anyhow::Error::msg)?
            );
            Ok(0)
        }
        ["run", w, id] => run(id, act(w)?),
        ["status", id] => {
            anyhow::ensure!(IDS.contains(id), "no such add-on");
            println!("{}", serde_json::to_string(&status(id))?);
            Ok(0)
        }
        ["accept", "aide"] => aide_accept(),
        ["data", id] => data(id),
        ["unblock", id, ip] => unblock(id, ip),
        _ => anyhow::bail!(
            "usage: guard addon plan|run <install|remove> <id> | status <id> | data <id> | unblock <id> <ip>"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(id: &str, codename: &str) -> Os {
        Os {
            id: id.into(),
            codename: codename.into(),
            pretty: format!("{id} {codename}"),
        }
    }

    #[test]
    fn web_firewall_needs_apache_and_starts_in_detect_only_mode() {
        assert!(
            modsecurity_steps(Action::Install, false)
                .unwrap_err()
                .contains("Apache is not installed")
        );
        let i = modsecurity_steps(Action::Install, true).unwrap();
        assert!(i.iter().any(|s| matches!(s, Step::Run { prog, args } if prog == "sed" && args.iter().any(|a| a.contains("DetectionOnly")))));
        let pos = |p: &str| {
            i.iter()
                .position(|s| matches!(s, Step::Run { prog, .. } if prog == p))
                .unwrap()
        };
        assert!(
            pos("apache2ctl") < pos("systemctl"),
            "the configuration is tested before Apache reloads"
        );
        assert!(modsecurity_steps(Action::Update, true).is_err());
        assert!(steps("modsecurity", Action::Install, &os("debian", "bullseye")).is_err());
        assert!(
            modsecurity_steps(Action::Remove, false)
                .unwrap()
                .iter()
                .any(|s| matches!(s, Step::Run { prog, .. } if prog == "a2dismod"))
        );
    }
    #[test]
    fn trufflehog_is_pinned_checked_unpacked_to_its_own_folder_and_removable() {
        let i = steps_with(
            "trufflehog",
            Action::Install,
            &os("debian", "bookworm"),
            false,
            &[],
        )
        .unwrap();
        assert!(
            matches!(&i[0], Step::Download { url, sha256, .. } if url.starts_with("https://github.com/trufflesecurity/trufflehog/releases/download/v") && sha256.len() == 64)
        );
        let text = i.iter().map(Step::describe).collect::<Vec<_>>().join("\n");
        assert!(
            text.contains("-C /usr/local/lib/guard-trufflehog trufflehog LICENSE"),
            "{text}"
        );
        assert!(
            !text.contains("| sh") && !text.contains("bash -c"),
            "{text}"
        );
        assert!(
            trufflehog_steps(Action::Install, "x86_64").is_ok()
                && trufflehog_steps(Action::Install, "aarch64").is_ok()
        );
        assert!(trufflehog_steps(Action::Install, "riscv64").is_err());
        assert!(trufflehog_steps(Action::Update, "x86_64").is_err());
        assert!(trufflehog_steps(Action::Remove, "x86_64").unwrap().iter().any(|s| matches!(s, Step::Run { args, .. } if args.contains(&TRUFFLEHOG_DIR.to_owned()))));
        assert!(
            steps_with(
                "trufflehog",
                Action::Install,
                &os("ubuntu", "focal"),
                false,
                &[]
            )
            .is_err()
        );
        let a = info("trufflehog").unwrap();
        assert!(a.risks.contains("AGPL") && a.risks.contains("never shows or saves a key"));
    }

    #[test]
    fn caddy_steps_replace_the_default_page_and_refuse_other_systems() {
        let i = steps("caddy", Action::Install, &os("ubuntu", "noble")).unwrap();
        assert!(i.iter().any(|s| matches!(s, Step::Write { path, content } if path == "/etc/caddy/Caddyfile" && content.contains("import /etc/caddy/conf.d/*"))));
        assert!(
            !i.iter().any(|s| matches!(s, Step::Download { .. })),
            "distro archive only"
        );
        assert!(steps("caddy", Action::Install, &os("ubuntu", "jammy")).is_err());
        assert!(steps("caddy", Action::Update, &os("debian", "bookworm")).is_err());
        assert!(
            steps("caddy", Action::Remove, &os("debian", "trixie"))
                .unwrap()
                .iter()
                .any(|s| matches!(s, Step::Run { args, .. } if args.contains(&"caddy".to_owned())))
        );
    }

    #[test]
    fn aide_steps_use_the_distro_archive_only() {
        let i = steps("aide", Action::Install, &os("debian", "trixie")).unwrap();
        assert!(i.iter().all(|s| !matches!(s, Step::Download { .. }) && !matches!(s, Step::Write { path, .. } if path != "/etc/aide/aide.conf.d/99_guard_ignore")), "no repository or key is added");
        assert!(
            matches!(&i[3], Step::Run { prog, args } if prog == "aideinit" && args.contains(&"-y".to_owned()))
        );
        assert!(steps("aide", Action::Install, &os("fedora", "")).is_err());
        assert!(steps("aide", Action::Update, &os("debian", "bookworm")).is_err());
        let r = steps("aide", Action::Remove, &os("ubuntu", "noble")).unwrap();
        assert!(
            matches!(&r[0], Step::Run { args, .. } if args.contains(&"--purge".to_owned()) && args.contains(&"aide".to_owned()))
        );
    }

    #[test]
    fn aide_summary_is_plain_and_cleaned() {
        assert!(aide_summary(0, "").starts_with("No file changed"));
        let t = aide_summary(4, "changed: /etc/passwd\n\x1b[31mred\n");
        assert!(
            t.starts_with("Some files changed") && t.contains("/etc/passwd") && !t.contains('\x1b')
        );
        assert!(aide_summary(17, "boom").contains("could not finish"));
    }

    #[test]
    fn reads_os_release() {
        let o = parse_os_release(
            "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_CODENAME=bookworm\n",
        );
        assert_eq!((o.id.as_str(), o.codename.as_str()), ("debian", "bookworm"));
        assert!(o.pretty.contains("Debian"));
    }

    #[test]
    fn crowdsec_steps_are_pinned_and_family_specific() {
        let s = steps("crowdsec", Action::Install, &os("ubuntu", "noble")).unwrap();
        assert!(
            matches!(&s[0], Step::Download { sha256, url, .. } if sha256.len() == 64 && url.starts_with("https://packagecloud.io/"))
        );
        assert!(
            matches!(&s[1], Step::Write { content, .. } if content.contains("/ubuntu/ noble main") && content.contains("signed-by="))
        );
        assert!(
            matches!(&s[3], Step::Run { prog, args } if prog == "apt-get" && args.contains(&"crowdsec".to_owned()))
        );
        assert!(
            matches!(&s[6], Step::Run { prog, args } if prog == "apt-get" && args.contains(&"crowdsec-firewall-bouncer-nftables".to_owned())),
            "blocker is installed after CrowdSec"
        );
        let d = steps("crowdsec", Action::Install, &os("debian", "bookworm")).unwrap();
        assert!(
            matches!(&d[1], Step::Write { content, .. } if content.contains("/debian/ bookworm main"))
        );
        let r = steps("crowdsec", Action::Remove, &os("debian", "bookworm")).unwrap();
        assert!(r.iter().any(
            |s| matches!(s, Step::Remove { path } if path.ends_with("crowdsec_crowdsec.list"))
        ));
    }

    #[test]
    fn update_and_rollback_steps_are_exact_and_need_an_install() {
        let o = os("debian", "bookworm");
        let u = steps_with("crowdsec", Action::Update, &o, true, &[]).unwrap();
        assert!(
            matches!(&u[1], Step::Run { prog, args } if prog == "apt-get" && args.contains(&"--only-upgrade".to_owned()) && args.contains(&"crowdsec".to_owned()))
        );
        assert!(
            steps_with("crowdsec", Action::Update, &o, false, &[]).is_err(),
            "nothing to update"
        );
        let prev = vec![
            "crowdsec=1.6.2".to_owned(),
            "crowdsec-firewall-bouncer-nftables=0.0.30".to_owned(),
        ];
        let r = steps_with("crowdsec", Action::Rollback, &o, true, &prev).unwrap();
        assert!(
            matches!(&r[0], Step::Run { args, .. } if args.contains(&"--allow-downgrades".to_owned()) && args.contains(&"crowdsec=1.6.2".to_owned()))
        );
        assert!(
            steps_with("crowdsec", Action::Rollback, &o, true, &[])
                .unwrap_err()
                .contains("No earlier version")
        );
        assert_eq!(Action::parse("rollback"), Some(Action::Rollback));
    }

    #[test]
    fn recorded_versions_must_be_safe_words_for_known_packages() {
        let ok = parse_prev(
            "crowdsec=1.6.2\ncrowdsec-firewall-bouncer-nftables=0.0.30+1\n",
            &CROWDSEC_PACKAGES,
        );
        assert_eq!(ok.len(), 2);
        let bad = parse_prev(
            "crowdsec=1.6; rm -rf /\nevil=1\ncrowdsec=--force\ncrowdsec=\n",
            &CROWDSEC_PACKAGES,
        );
        assert!(bad.is_empty(), "{bad:?}");
    }

    #[test]
    fn history_lines_are_short_and_newest_first() {
        let a = history_line(0, "crowdsec", Action::Install, &Ok(()));
        assert_eq!(a, "1970-01-01 00:00:00 UTC  install crowdsec: done");
        let b = history_line(
            86400,
            "crowdsec",
            Action::Update,
            &Err("apt failed\nsecond line".into()),
        );
        assert_eq!(
            b,
            "1970-01-02 00:00:00 UTC  update crowdsec: failed (apt failed)"
        );
        let long = history_line(0, "crowdsec", Action::Remove, &Err("x".repeat(500)));
        assert!(long.len() < 200);
        let text = format!("{a}\n\n{b}\n");
        assert_eq!(
            history_text(&text, 10).lines().collect::<Vec<_>>(),
            vec![b.as_str(), a.as_str()]
        );
        assert_eq!(history_text(&text, 1), b);
        assert_eq!(history_text("", 5), "");
    }

    #[test]
    fn unsupported_and_unknown_are_refused() {
        assert!(
            steps("crowdsec", Action::Install, &os("fedora", "x"))
                .unwrap_err()
                .contains("Debian 12")
        );
        assert!(steps("crowdsec", Action::Install, &os("debian", "forky")).is_err());
        let t = steps("crowdsec", Action::Install, &os("debian", "trixie")).unwrap();
        assert!(
            matches!(&t[1], Step::Write { content, .. } if content.contains("/crowdsec/any/ any main"))
        );
        assert!(steps("rm -rf /", Action::Install, &os("debian", "bookworm")).is_err());
        assert!(info("nope").is_none());
        assert_eq!(Action::parse("install"), Some(Action::Install));
        assert_eq!(Action::parse("sh"), None);
    }

    #[test]
    fn plan_text_lists_every_step_and_the_rescue() {
        let t = plan_text("crowdsec", Action::Install, &os("debian", "bookworm")).unwrap();
        assert!(t.contains("1. Download https://packagecloud.io/crowdsec/crowdsec/gpgkey"));
        assert!(t.contains("4. Run: apt-get"));
        assert!(t.contains("8. Run: systemctl restart crowdsec-firewall-bouncer"));
        assert!(t.contains("cscli decisions delete --all"));
        assert!(
            !plan_text("crowdsec", Action::Remove, &os("debian", "bookworm"))
                .unwrap()
                .contains("What might break")
        );
    }

    #[test]
    fn status_reads_job_result_and_install_marker() {
        let dir = std::env::temp_dir().join(format!("guard-addon-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let o = os("debian", "bookworm");
        assert_eq!(status_in(&dir, "crowdsec", false, true, &o).state, "absent");
        assert_eq!(
            status_in(&dir, "crowdsec", true, true, &o).state,
            "installed"
        );
        std::fs::write(
            dir.join("crowdsec.job"),
            format!("{} install\n", std::process::id()),
        )
        .unwrap();
        let v = status_in(&dir, "crowdsec", false, true, &o);
        assert_eq!(
            (v.state.as_str(), v.action.as_str()),
            ("working", "install")
        );
        std::fs::write(dir.join("crowdsec.job"), "999999999 install\n").unwrap();
        std::fs::write(
            dir.join("crowdsec.result"),
            "failed: apt-get failed (exit 100)\n",
        )
        .unwrap();
        std::fs::write(dir.join("crowdsec.log"), "step 1\nFAILED: x\n").unwrap();
        let v = status_in(&dir, "crowdsec", false, true, &o);
        assert_eq!(v.state, "failed");
        assert!(v.msg.starts_with("failed: apt-get"));
        assert_eq!(
            status_in(&dir, "crowdsec", true, true, &o).action,
            "remove",
            "half-installed is offered for removal"
        );
        std::fs::remove_file(dir.join("crowdsec.result")).unwrap();
        assert_eq!(
            status_in(&dir, "crowdsec", false, false, &o).state,
            "unsupported",
            "no systemd"
        );
        assert!(v.log.contains("FAILED"));
        assert_eq!(
            status_in(&dir, "crowdsec", false, true, &os("fedora", "x")).state,
            "unsupported"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn decisions_parse_both_shapes_and_skip_junk() {
        let nested = r#"[{"id":1,"decisions":[{"value":"203.0.113.9","scenario":"crowdsecurity/ssh-bf","duration":"3h59m","type":"ban"},{"value":"not an ip","scenario":"x"}]}]"#;
        let b = parse_decisions(nested);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].ip, "203.0.113.9");
        assert_eq!(
            parse_decisions(
                r#"[{"value":"2001:db8::1","scenario":"s\u001b[31m","duration":"1h"}]"#
            )[0]
            .reason,
            "s [31m"
        );
        assert!(parse_decisions("null").is_empty());
        assert!(parse_decisions("garbage").is_empty());
    }

    #[test]
    fn a_job_runs_steps_logs_and_stops_at_a_bad_download() {
        let dir = std::env::temp_dir().join(format!("guard-step-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let logf = std::fs::File::create(dir.join("log")).unwrap();
        let f = dir.join("hello.txt");
        do_step(
            &Step::Write {
                path: f.display().to_string(),
                content: "hi\n".into(),
            },
            &logf,
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "hi\n");
        assert!(
            do_step(
                &Step::Run {
                    prog: "false".into(),
                    args: vec![]
                },
                &logf
            )
            .is_err()
        );
        do_step(
            &Step::Run {
                prog: "true".into(),
                args: vec![],
            },
            &logf,
        )
        .unwrap();
        do_step(
            &Step::Remove {
                path: f.display().to_string(),
            },
            &logf,
        )
        .unwrap();
        do_step(
            &Step::Remove {
                path: f.display().to_string(),
            },
            &logf,
        )
        .unwrap();
        assert!(
            do_step(
                &Step::Download {
                    url: "http://insecure.example/x".into(),
                    dest: dir.join("d").display().to_string(),
                    sha256: "0".repeat(64)
                },
                &logf
            )
            .is_err()
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}

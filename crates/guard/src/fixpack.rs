//! Community fix packs: a signed text file of fixed, declarative steps. No scripts, ever.
//!
//! A pack is a small text file with a detached SSH signature next to it (`name.pack` and `name.pack.sig`,
//! made with `ssh-keygen -Y sign -n guard-fixpack`). Guard checks the signature with the system `ssh-keygen`
//! against `/etc/guard/fixpack-signers`, a list the owner writes (in `allowed_signers` format), before it reads
//! a single step. A pack that is unsigned, signed by a stranger or changed afterwards is refused. There is no
//! switch to skip the check.
//!
//! The only step is `tighten <mask> <path>`: take away permission bits. The mask is octal, only group and
//! other bits (`0o077` at most) can go, and the owner's bits, setuid and setgid are never touched. Symbolic
//! links are skipped, system folders are refused, and the old permissions are written down first so
//! `guard fixpack restore` puts them back.
//!
//! ```text
//! guard-fixpack 1
//! signer: alice@example.org
//! title: Close the upload folder
//! tighten 0027 /var/www/app/uploads
//! tighten 0077 /etc/myapp/secret.conf
//! ```

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::{permfix, sanitize};

/// Who may sign packs, in `allowed_signers` format (root writes it).
pub const SIGNERS: &str = "/etc/guard/fixpack-signers";
/// Where the old permissions are kept.
pub const JOURNAL: &str = "/var/lib/guard/fixpacks/journal";
const HISTORY: &str = "/var/lib/guard/addons/history.log";
const NAMESPACE: &str = "guard-fixpack";
const MAX_BYTES: u64 = 16 * 1024;
const MAX_STEPS: usize = 50;
/// A pack may never touch these.
const FORBIDDEN: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/boot",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/sudoers",
    "/etc/ssh/sshd_config",
];

/// One step of a pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Permission bits to take away.
    pub mask: u32,
    /// Absolute path.
    pub path: PathBuf,
}

/// A parsed pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pack {
    /// Who signed it (must match the signers file).
    pub signer: String,
    /// One line for people.
    pub title: String,
    /// The steps.
    pub steps: Vec<Step>,
}

fn forbidden(path: &Path) -> bool {
    FORBIDDEN
        .iter()
        .any(|f| path == Path::new(f) || path.starts_with(f))
}

/// Reads the text of a pack. Anything it does not understand is an error, never ignored.
pub fn parse(text: &str) -> Result<Pack, String> {
    let mut lines = text.lines();
    if lines.next().map(str::trim) != Some("guard-fixpack 1") {
        return Err("not a Guard fix pack (the first line must be: guard-fixpack 1)".into());
    }
    let (mut signer, mut title, mut steps) = (None, None, Vec::new());
    for raw in lines {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(v) = line.strip_prefix("signer:") {
            signer = Some(v.trim().to_owned());
        } else if let Some(v) = line.strip_prefix("title:") {
            title = Some(v.trim().to_owned());
        } else if let Some(rest) = line.strip_prefix("tighten ") {
            let (mask, path) = rest
                .trim()
                .split_once(' ')
                .ok_or("a tighten step needs a mask and a path")?;
            let mask = u32::from_str_radix(mask, 8)
                .map_err(|_| format!("bad mask {}", sanitize::clean(mask)))?;
            if mask == 0 || mask & !0o077 != 0 {
                return Err(format!(
                    "mask {mask:04o} is not allowed: only group and other bits (up to 0077) can be removed"
                ));
            }
            let path = PathBuf::from(path.trim());
            if !path.is_absolute()
                || path.components().any(|c| {
                    matches!(
                        c,
                        std::path::Component::ParentDir | std::path::Component::CurDir
                    )
                })
            {
                return Err(format!(
                    "{}: the path must be absolute with no . or ..",
                    sanitize::clean(&path.to_string_lossy())
                ));
            }
            if forbidden(&path) {
                return Err(format!(
                    "{}: a fix pack may not touch this",
                    sanitize::clean(&path.to_string_lossy())
                ));
            }
            steps.push(Step { mask, path });
        } else {
            return Err(format!("unknown line: {}", sanitize::clean(line)));
        }
    }
    let signer = signer
        .filter(|s| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "@._+-".contains(c))
        })
        .ok_or("the pack needs a signer: line (letters, digits and @ . _ + - only)")?;
    if steps.is_empty() || steps.len() > MAX_STEPS {
        return Err(format!("a pack has 1 to {MAX_STEPS} steps"));
    }
    Ok(Pack {
        signer,
        title: sanitize::clean(&title.unwrap_or_default()),
        steps,
    })
}

/// Checks the detached signature with the system `ssh-keygen`. `Ok` only when the signer is trusted.
pub fn verify_signature(
    pack: &Path,
    sig: &Path,
    signers: &Path,
    signer: &str,
) -> Result<(), String> {
    let tool = ["/usr/bin/ssh-keygen", "/bin/ssh-keygen"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .ok_or("ssh-keygen is not installed (apt install openssh-client)")?;
    if !signers.exists() {
        return Err(format!(
            "{} does not exist: nobody is trusted to sign packs yet",
            signers.display()
        ));
    }
    let input = std::fs::File::open(pack).map_err(|e| e.to_string())?;
    let out = Command::new(tool)
        .args(["-Y", "verify", "-f"])
        .arg(signers)
        .args(["-I", signer, "-n", NAMESPACE, "-s"])
        .arg(sig)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::from(input))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| e.to_string())?;
    if out.success() {
        Ok(())
    } else {
        Err("the signature does not match a trusted signer, or the pack was changed".into())
    }
}

/// Reads, checks the signature of, and parses a pack file.
pub fn load(file: &Path, signers: &Path) -> Result<Pack, String> {
    let md = std::fs::symlink_metadata(file).map_err(|e| format!("{}: {e}", file.display()))?;
    if !md.is_file() || md.len() > MAX_BYTES {
        return Err("the pack must be a plain file under 16 KiB".into());
    }
    let text = std::fs::read_to_string(file).map_err(|e| e.to_string())?;
    let pack = parse(&text)?;
    let mut sig = file.as_os_str().to_owned();
    sig.push(".sig");
    verify_signature(file, Path::new(&sig), signers, &pack.signer)?;
    Ok(pack)
}

/// What would change, one line per step that has something to do.
#[must_use]
pub fn candidates(pack: &Pack) -> Vec<permfix::Candidate> {
    pack.steps
        .iter()
        .filter_map(|s| permfix::inspect_dropping(&s.path, s.mask))
        .filter(|c| c.new_mode() != c.mode)
        .collect()
}

/// The plan as text, with the pack's title and signer first.
#[must_use]
pub fn plan_text(pack: &Pack) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "Fix pack: {} (signed by {})",
        pack.title,
        sanitize::clean(&pack.signer)
    );
    let list = candidates(pack);
    if list.is_empty() {
        s.push_str("Nothing to change: every listed item is already as tight, or missing.\n");
    } else {
        s.push_str(&permfix::plan_text(&list));
    }
    s
}

fn note_history(what: &str) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    crate::chain::append(
        Path::new(HISTORY),
        &format!("{}  {what}", crate::rescue::format_unix(now)),
    );
}

/// `guard fixpack plan <file> | hash <file> | apply <file> <hash> | restore`. Needs root.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let signers = Path::new(SIGNERS);
    let journal = Path::new(JOURNAL);
    let _ = std::io::stdout().flush();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["plan", file] => match load(Path::new(file), signers) {
            Ok(p) => print!("{}", plan_text(&p)),
            Err(e) => {
                println!("Refused: {e}");
                return Ok(1);
            }
        },
        ["hash", file] => match load(Path::new(file), signers) {
            Ok(p) => println!("{}", crate::ui::helper::plan_hash(&plan_text(&p))),
            Err(e) => {
                println!("Refused: {e}");
                return Ok(1);
            }
        },
        ["apply", file, hash] => {
            let pack = match load(Path::new(file), signers) {
                Ok(p) => p,
                Err(e) => {
                    println!("Refused: {e}");
                    return Ok(1);
                }
            };
            if crate::ui::helper::plan_hash(&plan_text(&pack)) != *hash {
                println!("The plan changed since you looked at it. Run plan again.");
                return Ok(1);
            }
            let done = permfix::apply(&candidates(&pack), journal);
            for l in &done {
                println!("{l}");
            }
            note_history(&format!(
                "fix pack \"{}\": {} item(s) changed",
                pack.title,
                done.iter().filter(|l| l.contains(" -> ")).count()
            ));
        }
        ["restore"] => {
            let done = permfix::restore(journal);
            for l in &done {
                println!("{l}");
            }
            if done.is_empty() {
                println!("Nothing to put back.");
            }
            note_history(&format!(
                "restore fix pack changes: {} item(s) put back",
                done.iter().filter(|l| l.contains(" -> ")).count()
            ));
        }
        _ => anyhow::bail!("usage: guard fixpack plan <file> | apply <file> <hash> | restore"),
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "guard-fixpack 1\nsigner: alice@example.org\ntitle: Close uploads\ntighten 0027 /var/www/app/uploads\n# note\ntighten 0077 /etc/myapp/secret.conf\n";

    #[test]
    fn a_good_pack_is_read() {
        let p = parse(GOOD).expect("parses");
        assert_eq!(p.signer, "alice@example.org");
        assert_eq!(p.steps.len(), 2);
        assert_eq!(p.steps[0].mask, 0o027);
    }

    #[test]
    fn anything_else_is_refused() {
        for bad in [
            "tighten 0027 /x\n",
            "guard-fixpack 1\nsigner: a\ntighten 0700 /var/x\n",
            "guard-fixpack 1\nsigner: a\ntighten 4000 /var/x\n",
            "guard-fixpack 1\nsigner: a\ntighten 0027 relative/path\n",
            "guard-fixpack 1\nsigner: a\ntighten 0027 /var/../etc/x\n",
            "guard-fixpack 1\nsigner: a\ntighten 0027 /usr/bin/sudo\n",
            "guard-fixpack 1\nsigner: a\ntighten 0027 /etc/shadow\n",
            "guard-fixpack 1\nsigner: a\nrun rm -rf /\n",
            "guard-fixpack 1\nsigner: a;b\ntighten 0027 /var/x\n",
            "guard-fixpack 1\nsigner: a\n",
        ] {
            assert!(parse(bad).is_err(), "should refuse: {bad}");
        }
    }

    #[test]
    fn an_unsigned_pack_is_never_loaded() {
        let d = std::env::temp_dir().join(format!("guard-fixpack-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        let pack = d.join("a.pack");
        std::fs::write(&pack, GOOD).expect("write");
        let signers = d.join("signers");
        std::fs::write(&signers, "alice@example.org ssh-ed25519 AAAA\n").expect("write");
        assert!(load(&pack, &signers).is_err());
        assert!(load(&pack, &d.join("missing")).is_err());
    }

    #[test]
    fn the_plan_only_lists_what_would_change() {
        let d = std::env::temp_dir().join(format!("guard-fixpack-plan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        let f = d.join("secret");
        std::fs::write(&f, "x").expect("write");
        std::fs::set_permissions(&f, std::os::unix::fs::PermissionsExt::from_mode(0o644))
            .expect("chmod");
        let pack = Pack {
            signer: "a".into(),
            title: "t".into(),
            steps: vec![
                Step {
                    mask: 0o077,
                    path: f.clone(),
                },
                Step {
                    mask: 0o077,
                    path: d.join("missing"),
                },
            ],
        };
        let list = candidates(&pack);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].new_mode(), 0o600);
    }
}

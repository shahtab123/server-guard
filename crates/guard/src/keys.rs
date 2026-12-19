//! Temporary SSH access keys: a key that stops working by itself.
//!
//! The expiry is enforced by sshd (`expiry-time` in `authorized_keys`), so it holds even if Guard is not running.
//! Guard only adds, lists and removes its own lines (marked `guard-temp-<id>`); every other line is left alone.

use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::sanitize;

const KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];
const MARK: &str = "guard-temp-";
/// Where copies of a file are kept before Guard rewrites it.
pub const BACKUP_DIR: &str = "/var/lib/guard/keys";

/// A key that passed the checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// Key type word.
    pub kind: String,
    /// Base64 body.
    pub body: String,
}

/// Accepts only `type base64 [comment]`. The comment is ignored (Guard writes its own).
pub fn parse_key(text: &str) -> Result<PublicKey, String> {
    let text = text.trim();
    if text.contains('\n') || text.contains('\r') || text.len() > 4000 {
        return Err("Give exactly one public key on one line.".into());
    }
    let mut it = text.split_whitespace();
    let (Some(kind), Some(body)) = (it.next(), it.next()) else {
        return Err("That is not a public key. It looks like: ssh-ed25519 AAAA... name".into());
    };
    if !KEY_TYPES.contains(&kind) {
        return Err(format!(
            "Key type {} is not accepted. Use ssh-ed25519 or another standard type.",
            sanitize::clean(kind)
        ));
    }
    if body.len() < 16
        || !body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
    {
        return Err("The key text is not valid. Paste the public key (the .pub file), never the private one.".into());
    }
    Ok(PublicKey {
        kind: kind.into(),
        body: body.into(),
    })
}

/// `YYYYMMDDHHMMSS` in UTC for a unix time (what sshd's `expiry-time` reads when it ends in Z).
#[must_use]
pub fn stamp(unix: u64) -> String {
    crate::rescue::format_unix(unix)
        .chars()
        .filter(char::is_ascii_digit)
        .take(14)
        .collect()
}

/// The `authorized_keys` line for a temporary key.
#[must_use]
pub fn line(key: &PublicKey, id: &str, expires: u64) -> String {
    format!(
        "expiry-time=\"{}Z\",restrict,pty {} {} {MARK}{id}",
        stamp(expires),
        key.kind,
        key.body
    )
}

/// A temporary line found in a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Short id to revoke it.
    pub id: String,
    /// Expiry as `YYYYMMDDHHMMSS`.
    pub expires: String,
}

/// Finds Guard's temporary lines in file text.
#[must_use]
pub fn find(text: &str) -> Vec<Found> {
    text.lines()
        .filter_map(|l| {
            let id = l.split_whitespace().last()?.strip_prefix(MARK)?.to_owned();
            let exp = l
                .strip_prefix("expiry-time=\"")?
                .split('Z')
                .next()?
                .to_owned();
            (id.len() == 8
                && id.chars().all(|c| c.is_ascii_hexdigit())
                && exp.len() == 14
                && exp.chars().all(|c| c.is_ascii_digit()))
            .then_some(Found { id, expires: exp })
        })
        .collect()
}

/// Removes lines whose id is in `ids`, or (when `expired_before` is set) whose time has passed.
#[must_use]
pub fn drop_lines(text: &str, ids: &[&str], expired_before: Option<&str>) -> (String, usize) {
    let mut kept = Vec::new();
    let mut removed = 0;
    for l in text.lines() {
        let hit = find(l).first().is_some_and(|f| {
            ids.contains(&f.id.as_str())
                || expired_before.is_some_and(|now| f.expires.as_str() <= now)
        });
        if hit {
            removed += 1;
        } else {
            kept.push(l);
        }
    }
    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    (out, removed)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A user's home directory, uid and gid from `/etc/passwd`; only ordinary accounts with a real home.
fn account(user: &str) -> Result<(PathBuf, u32, u32), String> {
    if user == "root" {
        return Err(
            "Temporary keys for root are refused. Give access to a normal admin user.".into(),
        );
    }
    if user.is_empty()
        || user.len() > 32
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err("That is not a user name.".into());
    }
    let passwd = std::fs::read_to_string("/etc/passwd").map_err(|e| e.to_string())?;
    for l in passwd.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 7 && f[0] == user {
            let (uid, gid) = (
                f[2].parse::<u32>().map_err(|_| "bad account")?,
                f[3].parse::<u32>().map_err(|_| "bad account")?,
            );
            if uid < 1000
                || f[5].is_empty()
                || !Path::new(f[5]).is_dir()
                || f[6].ends_with("nologin")
                || f[6].ends_with("false")
            {
                return Err("That account cannot log in.".into());
            }
            return Ok((PathBuf::from(f[5]), uid, gid));
        }
    }
    Err("No such user on this server.".into())
}

fn random_id() -> String {
    let mut b = [0_u8; 4];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
        .is_err()
    {
        b = now_secs().to_le_bytes()[..4].try_into().unwrap_or([7; 4]);
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Adds a temporary key for `user`, valid `hours` hours. Returns the id.
pub fn add(user: &str, key: &PublicKey, hours: u64) -> Result<String, String> {
    if !(1..=720).contains(&hours) {
        return Err("Hours must be between 1 and 720 (30 days).".into());
    }
    let (home, uid, gid) = account(user)?;
    let ssh = home.join(".ssh");
    if !ssh.exists() {
        std::fs::create_dir(&ssh).map_err(|e| e.to_string())?;
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
        chown(&ssh, Some(uid), Some(gid)).map_err(|e| e.to_string())?;
    }
    let md = std::fs::symlink_metadata(&ssh).map_err(|e| e.to_string())?;
    if !md.is_dir() || md.uid() != uid {
        return Err(
            "The .ssh folder is not the user's own plain folder, so Guard will not touch it."
                .into(),
        );
    }
    let file = ssh.join("authorized_keys");
    if let Ok(m) = std::fs::symlink_metadata(&file) {
        if !m.is_file() {
            return Err("authorized_keys is not a plain file, so Guard will not touch it.".into());
        }
    }
    let id = random_id();
    let text = line(key, &id, now_secs() + hours * 3600);
    let existed = file.exists();
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&file)
        .map_err(|e| e.to_string())?;
    // Make sure the new line starts on its own line.
    if existed && std::fs::read(&file).is_ok_and(|b| !b.is_empty() && b.last() != Some(&b'\n')) {
        writeln!(f).map_err(|e| e.to_string())?;
    }
    writeln!(f, "{text}").map_err(|e| e.to_string())?;
    if !existed {
        chown(&file, Some(uid), Some(gid)).map_err(|e| e.to_string())?;
    }
    Ok(id)
}

/// Every account's authorized_keys that Guard may read: plain files in ordinary users' `.ssh` folders.
fn files() -> Vec<PathBuf> {
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() >= 7 && f[2].parse::<u32>().is_ok_and(|u| u >= 1000) && !f[5].is_empty())
                .then(|| Path::new(f[5]).join(".ssh/authorized_keys"))
        })
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
        .collect()
}

/// Rewrites one file without the chosen lines, after saving a copy. Returns how many were removed.
fn rewrite(path: &Path, ids: &[&str], expired_before: Option<&str>) -> Result<usize, String> {
    let md = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let (out, n) = drop_lines(&text, ids, expired_before);
    if n == 0 {
        return Ok(0);
    }
    std::fs::create_dir_all(BACKUP_DIR).map_err(|e| e.to_string())?;
    std::fs::set_permissions(BACKUP_DIR, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    let name = format!("{}-{}", md.uid(), now_secs());
    std::fs::write(Path::new(BACKUP_DIR).join(name), &text).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("guard-tmp");
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(out.as_bytes()))
        .map_err(|e| e.to_string())?;
    chown(&tmp, Some(md.uid()), Some(md.gid())).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(n)
}

/// `sudo guard keys add <user> <hours> <public key...> | list | prune | revoke <id>`.
pub fn cli(args: &[String]) -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["add", user, hours, key @ ..] if !key.is_empty() => {
            let hours: u64 = hours
                .parse()
                .map_err(|_| anyhow::anyhow!("hours must be a number"))?;
            let key = parse_key(&key.join(" ")).map_err(anyhow::Error::msg)?;
            match add(user, &key, hours) {
                Ok(id) => println!(
                    "Added key {id} for {user}. It stops working by itself in {hours} hour(s). Remove it sooner with: sudo guard keys revoke {id}"
                ),
                Err(e) => {
                    println!("{e}");
                    return Ok(1);
                }
            }
        }
        ["list"] => {
            let now = stamp(now_secs());
            let mut n = 0;
            for p in files() {
                for f in find(&std::fs::read_to_string(&p).unwrap_or_default()) {
                    n += 1;
                    println!(
                        "{}  {}  expires {}Z  {}",
                        f.id,
                        if f.expires <= now {
                            "expired"
                        } else {
                            "active "
                        },
                        f.expires,
                        sanitize::clean(&p.to_string_lossy())
                    );
                }
            }
            if n == 0 {
                println!("No temporary keys.");
            }
        }
        ["prune"] => {
            let now = stamp(now_secs());
            let mut total = 0;
            for p in files() {
                total += rewrite(&p, &[], Some(&now)).map_err(anyhow::Error::msg)?;
            }
            println!("Removed {total} expired key(s).");
        }
        ["revoke", id] => {
            anyhow::ensure!(
                id.len() == 8 && id.chars().all(|c| c.is_ascii_hexdigit()),
                "that is not a key id"
            );
            let mut total = 0;
            for p in files() {
                total += rewrite(&p, &[id], None).map_err(anyhow::Error::msg)?;
            }
            println!(
                "{}",
                if total == 0 {
                    "No such temporary key."
                } else {
                    "Removed. It cannot be used again."
                }
            );
            return Ok(u8::from(total == 0));
        }
        _ => anyhow::bail!(
            "usage: guard keys add <user> <hours> <public key> | list | prune | revoke <id>"
        ),
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl laptop";

    #[test]
    fn only_one_plain_public_key_is_accepted() {
        let k = parse_key(KEY).unwrap();
        assert_eq!(k.kind, "ssh-ed25519");
        for bad in [
            "",
            "ssh-ed25519",
            "ssh-dss AAAAB3NzaC1kc3MAAACB",
            "ssh-ed25519 not base64!!",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "command=\"rm -rf /\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMq",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMq\nssh-rsa AAAAB3NzaC1yc2EAAAADAQAB",
        ] {
            assert!(parse_key(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_line_has_a_utc_expiry_and_no_forwarding() {
        let k = parse_key(KEY).unwrap();
        let l = line(&k, "0a1b2c3d", 86_400);
        assert!(l.starts_with("expiry-time=\"19700102000000Z\",restrict,pty ssh-ed25519 AAAA"));
        assert!(l.ends_with("guard-temp-0a1b2c3d"));
        assert!(!l.contains("laptop"), "the owner's comment is dropped");
    }

    #[test]
    fn finds_and_drops_only_guards_own_lines() {
        let k = parse_key(KEY).unwrap();
        let mine = line(&k, "0a1b2c3d", 86_400);
        let other = line(&k, "ffffffff", 4_000_000_000);
        let text =
            format!("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIxxxxxxxxxxxx owner\n{mine}\n{other}\n");
        let f = find(&text);
        assert_eq!(
            f.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(),
            vec!["0a1b2c3d", "ffffffff"]
        );
        let (out, n) = drop_lines(&text, &["0a1b2c3d"], None);
        assert_eq!(n, 1);
        assert!(out.contains("owner") && !out.contains("0a1b2c3d") && out.contains("ffffffff"));
        let (out, n) = drop_lines(&text, &[], Some("20300101000000"));
        assert_eq!(n, 1, "only the expired one goes");
        assert!(out.contains("ffffffff") && out.contains("owner"));
        let (same, n) = drop_lines("a\nb\n", &["0a1b2c3d"], None);
        assert_eq!((same.as_str(), n), ("a\nb\n", 0));
    }

    #[test]
    fn root_and_odd_user_names_are_refused() {
        assert!(account("root").is_err());
        for bad in ["", "a b", "../x", "x;y", "a\nb"] {
            assert!(account(bad).is_err(), "{bad}");
        }
        assert!(add("nobody", &parse_key(KEY).unwrap(), 0).is_err());
        assert!(add("nobody", &parse_key(KEY).unwrap(), 721).is_err());
    }
}

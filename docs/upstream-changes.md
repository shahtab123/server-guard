# Upstream changes

Milestone 1 keeps the vps-ready tree at `891a14d` and adds Guard beside it.

## Changes to upstream files

| File | Why |
| --- | --- |
| `.gitattributes` (new) | Force LF line endings so Askama templates and snapshots match Linux tests. |
| `crates/vps-ready/testdata/hosts/ubuntu-24.04/cmd/sshd-T-before-login.stderr` | EOL-only renormalize after adding `.gitattributes`. |
| `crates/vps-ready/src/audit/mod.rs` | Export `internet_exposure` / `ExposedPort` / `InternetExposure` so Guard's DB and admin checks reuse FW-003 reachability (firewall-blocked listeners are not reported as open). No behaviour change to FW-003 itself. |

## Milestone 1 review fixes (this tree)

- `EXP-SECRET-001`: ownership-aware (stock `640 root:shadow` passes); walk limits → unknown; public certs ignored.
- Break-in lists live only in the `breakin` section (not findings/score); collection failure → "could not list".
- `sanitize::format_item_list`: 120-char limit per untrusted item; Guard prose not truncated; omitted count.
- `EXP-KEV-001`: local distro fixed-version map; undecidable → unknown.
- `EXP-DB-001` / `EXP-ADMIN-001`: reuse `internet_exposure`.
- `test/guard-matrix.sh`: hash+mode+owner+mtime; includes `/var/lib`.
- `guard doctor`: Debian 12/13 and Ubuntu 22.04/24.04 only.

A full-tree `git add --renormalize .` was **not** committed (EOL-only noise). Upstream unit
tests were run on an LF copy when the Windows working tree still had CRLF.

The `crates/guard` package depends on the `vps-ready` library (`facts`, `audit`, `sys`).

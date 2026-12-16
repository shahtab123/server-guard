# Upstream changes

Milestone 1 keeps the vps-ready tree at `891a14d` and adds Guard beside it.

## Changes to upstream files

| File | Why |
| --- | --- |
| `.gitattributes` (new) | Force LF line endings. Without this, a Windows checkout turns Askama templates and snapshots into CRLF and upstream `insta` / plan tests fail in Linux containers. |
| `crates/vps-ready/testdata/hosts/ubuntu-24.04/cmd/sshd-T-before-login.stderr` | EOL-only renormalize after adding `.gitattributes` (content unchanged). |

No Rust logic under `crates/vps-ready`, `crates/sshd-config`, or `crates/vpsready`
was edited. A full-tree `git add --renormalize .` was **not** committed here (hundreds
of EOL-only files); run that once on a Linux checkout if the working tree still shows
phantom CRLF diffs. Upstream unit tests for this milestone were run on an LF copy of
the tree in `/tmp`.

The `crates/guard` package depends on the `vps-ready` library (`facts`, `audit`,
`sys`) only.

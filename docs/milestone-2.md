# Milestone 2 — safe fixes

## Commands (guard)

| Command | Behaviour |
| --- | --- |
| `guard plan [--profile personal]` | Upstream plan via Personal profile; prints finding→module map |
| `guard apply` | Rescue sheet, then upstream apply (`current_exe` = guard for dead-man) |
| `guard confirm` | Upstream confirm; **refused** if `GUARD_ASSISTANT` / `guard-agent` |
| `guard undo --last\|--txn` | Upstream `rollback` |
| `guard history` | Upstream history |
| `guard setup --plan [--config]` | Plan only from `guard.toml` / Personal; changes nothing |
| `guard rollback` / `version` | Forwarded to `vps_ready::cli` for the timer and boot hook |

## Personal profile

`crates/guard/profiles/personal.toml` extends upstream `minimal` and adds `ssh.bruteforce`.

Modules: `user.admin`, `ssh.server`, `firewall.inbound`, `kernel.sysctl`, `updates.auto`, `ssh.bruteforce`.

## Debian 12 vm-cycle extras

See `tmp-reports/vm-cycle/NOTES-debian-12-extra4.md` (commands + pass/fail; large logs stay beside the notes, not committed).

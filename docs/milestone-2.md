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

## Fast QEMU acceptance (M2)

Harness: `test/guard-m2-fast.sh` — one boot, CoW disk, QEMU `savevm`/`loadvm` between cases, 1m deadman for not-confirm tests. Parallel: `scripts/run-m2-fast-parallel.sh`.

Results + per-case timings: `tmp-reports/m2-fast/NOTES.md`.

All four distros **OK** (debian-12/13, ubuntu-22.04/24.04). Upstream `vm-cycle` / `cargo test` not re-run after the rule change (no engine/timer edits).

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

Modules: `user.admin` (login name `sysadmin`, so Ubuntu cloud images with an orphan `admin` group still apply), `ssh.server`, `firewall.inbound`, `kernel.sysctl`, `updates.auto`, `ssh.bruteforce`.

## `apply --module` without `--profile`

With **no** `--profile`, Guard does not load Personal. Upstream then runs only the modules named on the command line (same as `vps-ready apply --module …`). That is how tests select a single module such as `kernel.sysctl`, `updates.auto`, `ssh.bruteforce`, or (with `--features testing`) `test.deadman`.

**Lockout modules** `ssh.server` and `firewall.inbound` are refused in this mode unless the caller passes an **explicit** `--deadman` flag:

- `--deadman 1m` (or any allowed duration) — arms the lockout timer, or
- `--deadman off` — explicitly skips the timer (upstream may still refuse the change for other safety reasons).

Passing only the default deadman (omitting `--deadman` on the argv) is not enough: Guard refuses so a lockout module cannot be applied by accident without stating the timer intent. With `--profile personal` (or any profile), the usual default `--deadman 5m` applies as before.

## Debian 12 vm-cycle extras

See `tmp-reports/vm-cycle/NOTES-debian-12-extra4.md` (commands + pass/fail; large logs stay beside the notes, not committed).

## Fast QEMU acceptance (M2)

Harness: `test/guard-m2-fast.sh` — one boot, CoW disk, QEMU `savevm`/`loadvm` between cases, golden disk cached under `.guard-images/m2-golden/`, 1m deadman for not-confirm tests. Parallel: `scripts/run-m2-fast-parallel.sh`.

Lockout cases use the **Personal** profile (real `ssh.server` / `firewall.inbound` / …), not `test.deadman`.

Results + per-case timings: `tmp-reports/m2-fast/NOTES.md`.

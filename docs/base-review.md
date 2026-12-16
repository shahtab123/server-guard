# Milestone 0: review of vps-ready

Date: 2026-12-17. Reviewed: https://github.com/bhimrazy/vps-ready at `891a14d` (release line v0.8.0), cloned to
`D:\vps-ready`.

## Decision: fork it. Do not rewrite.

The hard part of Guard is changing SSH and the firewall without locking the owner out. vps-ready already does that
carefully, with many tests. A rewrite would spend months rebuilding it and would likely be worse at first.

How to fork:

- Keep the full history and both licence files (MIT OR Apache-2.0).
- Add Guard as new crates in the same workspace (`crates/guard`, later `crates/guard-web`).
- Change upstream files only when there is no other way, so upstream releases stay easy to merge.
- Send general fixes upstream.

## How this review was done

Read only. Nothing from vps-ready was built, run or installed. So nothing here proves it works; it says the code is
written the way it should be. Parts of the code were read in full (timer, confirm, session detection), others by
search. The individual SSH and firewall modules were **not** read line by line.

## What is good

| Area | Finding |
|---|---|
| Lockout timer (`engine/deadman.rs`) | systemd timer plus a boot hook, so a reboot mid-change also rolls back. Uses time since boot, not the clock. If time cannot be read, it counts as expired. Retries a failed rollback. |
| Timer's copy of the program | Refused unless root-owned, not writable by others, and not under `/tmp` or `/home`. Run once before being trusted. |
| Confirm | Refused from the same session, an older session, the wrong port or a non-admin user. |
| Apply and undo | Journal of each step, backup before change, check after, roll back on failure. A half-written journal line is ignored. |
| Running commands | No shell anywhere outside tests. Arguments are passed separately, with timeouts. |
| Files | Atomic writes; symlinks and `..` refused on the sensitive paths. |
| Code rules | `unsafe` forbidden; `unwrap`, `expect` and `panic` rejected by the linter. |
| Tests | Real virtual machines on 5 systems (Debian 12, 13; Ubuntu 22.04, 24.04, 26.04), containers per module, fuzzing. |
| Releases | Pinned build actions, `cargo-deny`, CodeQL, rebuild check, signed checksums, build proof and parts list. |

## Problems found

| # | Problem | Effect on Guard | What to do |
|---|---|---|---|
| 1 | Young project (first commit 2026-10-11), one real maintainer, before 1.0, no promise the library stays stable | It could change or stop | Fork and pin; merge releases on purpose |
| 2 | Its VM tests failed twice in the last nightly runs inside the test cycle itself (debian-12, ubuntu-24.04), while passing on other runs of the same code | A flaky or real fault in apply or rollback; logs need a GitHub login and were not read | Run the VM cycles ourselves, many times, before milestone 2 ships |
| 3 | No score. The audit gives pass, fail, unknown, skip and a severity | Milestone 1 needs a score out of 100 | Build it in `guard` |
| 4 | `apply`, `confirm` and `rollback` have no `--json` | PLAN wants `--json` everywhere | Add in `guard` (milestone 2) |
| 5 | The timer calls the program back as `rollback --txn ID --deadman`, `rollback --deadman-boot` and `version`; names and paths say `vps-ready` | A `guard` program that uses the engine must answer those commands | Forward them to `vps_ready::cli` |
| 6 | The session is found by looking for an `sshd` parent process | A background service (watch, or a web page started at boot) has no session, so it cannot safely change SSH or the firewall | Start the UI with `sudo guard ui` from SSH, as PLAN says. Confirm stays a **new** SSH login, never a button in the same tunnel |
| 7 | The engine itself does not check for root or who is asking; the command line does | A root helper calling the engine must do those checks | Accept only known IDs, check the caller, in milestone 3a |
| 8 | Commands are found through a fixed `PATH`, not by full path, and the rest of the environment is passed on | Small risk for a root helper | Clear the environment in the helper before calling the engine |
| 9 | The installer checks the signature only if `gh` or `cosign` is present; otherwise the checksum in the script itself | Weaker than PLAN wants | Guard's install must require the signature check |
| 10 | It refuses to manage the firewall while `ufw` or `firewalld` is active; no RHEL or Alpine | Many existing servers use `ufw` | `guard doctor` says so clearly; handle later |
| 11 | Stated gap: with its `ssh_via` option, a login from a local container over a Docker bridge is not caught by confirm | Narrow case | Note only |

## Fit with the plan

- **Web process and root helper:** possible. The library exposes the audit, facts and engine, so a separate root
  helper can call them and the web process can stay without rights. This is new work, not something vps-ready has.
- **Milestone 1:** mostly present. Its checks already cover SSH login, automatic updates, pending reboot, firewall
  default deny, Docker published ports, open listeners and kernel settings, with `--json` for `audit`.
- **Missing for Guard:** score, Must/Optional/Advanced labels, `report` with before and after, `doctor`, break-in
  check, exploited-flaw list (CISA KEV), readable secrets and open databases, watch, alerts, traps, web UI.

## Before trusting it (not done here)

1. Build it and run its tests on Linux.
2. Run its VM cycles repeatedly (problem 2).
3. Read `ssh_server`, `firewall_inbound` and `sshd-config` line by line, or have the outside review in milestone 4
   cover them.

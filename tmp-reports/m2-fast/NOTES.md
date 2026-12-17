# Milestone 2 fast QEMU suite — results

Harness: `test/guard-m2-fast.sh` (one boot + CoW + `savevm`/`loadvm` between cases).
Parallel runner: `scripts/run-m2-fast-parallel.sh` / `scripts/run-m2-fast-ubuntu.sh`.
Deadman not-confirm window: **1m**.
Binary: musl `guard` with `--features testing` (for `test.deadman`).
Images: `.guard-images/*.qcow2`.

Upstream `cargo test` / `vm-cycle.sh`: **not re-run** (per rule change; no engine/timer edits).

## Wall clock

| Run | Wall | Result |
| --- | --- | --- |
| 4-way parallel (2048 MB) — Debian | ~617–619s per guest | **OK** debian-12, debian-13 |
| Ubuntu-only parallel retry | **852s** | **OK** ubuntu-22.04, ubuntu-24.04 |

## Per-case timings (seconds)

### debian-12 (TOTAL 617s)

| Case | s |
| --- | ---: |
| boot_golden | 407 |
| apply_undo | 22 |
| password_refuse | 2 |
| ufw_refuse | 2 |
| docker_publish | 71 |
| fw_ssh_refuse | 0 |
| confirm_session | 5 |
| deadman_timeout | 67 |
| deadman_reboot | 31 |

### debian-13 (TOTAL 619s)

| Case | s |
| --- | ---: |
| boot_golden | 422 |
| apply_undo | 15 |
| password_refuse | 2 |
| ufw_refuse | 1 |
| docker_publish | 73 |
| fw_ssh_refuse | 0 |
| confirm_session | 3 |
| deadman_timeout | 66 |
| deadman_reboot | 29 |

### ubuntu-22.04 (TOTAL 707s)

| Case | s |
| --- | ---: |
| boot_golden | 508 |
| apply_undo | 7 |
| password_refuse | 2 |
| ufw_refuse | 2 |
| docker_publish | 45 |
| fw_ssh_refuse | 1 |
| confirm_session | 3 |
| deadman_timeout | 67 |
| deadman_reboot | 63 |

### ubuntu-24.04 (TOTAL 851s)

| Case | s |
| --- | ---: |
| boot_golden | 660 |
| apply_undo | 5 |
| password_refuse | 1 |
| ufw_refuse | 3 |
| docker_publish | 61 |
| fw_ssh_refuse | 0 |
| confirm_session | 4 |
| deadman_timeout | 67 |
| deadman_reboot | 41 |

## Notes

- `boot_golden` is one-time setup (cloud-init + docker.io + guard install + `savevm`), not a revertible case. It dominates wall time (6–11 min).
- Cases after golden are mostly **0–73s**; `deadman_timeout` is ~67s by design (1m deadline).
- Full 4-way wall was previously ~10.5 min when all finished; Ubuntu retry alone was ~14 min because golden docker install was cold again.

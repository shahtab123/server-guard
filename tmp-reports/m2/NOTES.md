# Milestone 2 QEMU acceptance notes

Harness: `test/guard-m2-vm.sh` via `scripts/start-m2-suite.sh` / `scripts/run-m2-debian13.sh`.

Binary: musl `guard` with `--features testing` (needed for `test.deadman`).
Images: `.guard-images/*.qcow2` (durable on D:).

## Results (2026-12-17)

| Distro | Result | Notes |
| --- | --- | --- |
| debian-12 | **OK** | Full suite including docker publish block, confirm session, deadman timeout + reboot |
| debian-13 | **OK** | Retried after Docker CLI gap (`docker.io` has no `/usr/bin/docker`; harness installs static CLI fallback) |
| ubuntu-22.04 | **OK** | |
| ubuntu-24.04 | **OK** | |

## Commands

```bash
# All four (serial):
bash scripts/start-m2-suite.sh

# Single distro:
GUARD_IMAGE_DIR=/mnt/d/server-guard/.guard-images \
GUARD_M2_REPORT=/mnt/d/server-guard/tmp-reports/m2 \
  bash test/guard-m2-vm.sh /tmp/guard-m2 debian-13
```

Reports per distro under `tmp-reports/m2/<distro>/`.

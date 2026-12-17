#!/bin/bash
set -euo pipefail
ROOT=/mnt/d/server-guard
# Images may live on D:; the musl binary must run from a Linux fs (/tmp),
# not /mnt/d (executing it there can segfault).
ln -sfn "$ROOT/.guard-images" /tmp/guard-images
# Always copy onto a Linux filesystem before exec (running from /mnt/d can segfault).
if [ -f /tmp/cargo-target-m2/x86_64-unknown-linux-musl/release/guard ]; then
  cp -f /tmp/cargo-target-m2/x86_64-unknown-linux-musl/release/guard /tmp/guard-m2
elif [ -f "$ROOT/.guard-images/guard-m2" ]; then
  cp -f "$ROOT/.guard-images/guard-m2" /tmp/guard-m2
else
  echo "no guard binary"; exit 2
fi
chmod +x /tmp/guard-m2
if [ -f /tmp/cargo-target-m2/x86_64-unknown-linux-musl/release/vps-ready ]; then
  cp -f /tmp/cargo-target-m2/x86_64-unknown-linux-musl/release/vps-ready /tmp/vps-ready
elif [ -f "$ROOT/.guard-images/vps-ready" ]; then
  cp -f "$ROOT/.guard-images/vps-ready" /tmp/vps-ready
fi
chmod +x /tmp/vps-ready 2>/dev/null || true
/tmp/guard-m2 version --json >/tmp/guard-m2-version.json \
  || { echo "guard binary broken"; exit 2; }
head -n 3 /tmp/guard-m2-version.json
export GUARD_IMAGE_DIR="$ROOT/.guard-images"
export GUARD_M2_REPORT="$ROOT/tmp-reports/m2"
mkdir -p "$GUARD_M2_REPORT"
bash "$ROOT/scripts/kill-qemu-only.sh" || true
exec bash "$ROOT/scripts/run-m2-all-distros.sh" /tmp/guard-m2

#!/bin/bash
# Run inside WSL Debian: the add-on VM case (real systemd, real network) on one image.
set -euo pipefail
ROOT=/mnt/d/server-guard
sed -i 's/\r$//' "$ROOT/test/guard-m2-fast.sh" || true
bash "$ROOT/scripts/kill-qemu-only.sh" || true
cp -f /var/tmp/guard-bin/guard-ui /tmp/guard-ui
chmod +x /tmp/guard-ui
export GUARD_IMAGE_DIR=$ROOT/.guard-images
export GUARD_M2_REPORT=$ROOT/tmp-reports/${GUARD_ONLY:-addon}
export GUARD_M2_RAM=${GUARD_M2_RAM:-2048}
export GUARD_GOLDEN_DIR=$GUARD_IMAGE_DIR/m2-golden
export GUARD_ONLY=${GUARD_ONLY:-addon}
ln -sfn "$GUARD_IMAGE_DIR" /tmp/guard-images
mkdir -p "$GUARD_M2_REPORT"
t0=$(date +%s)
bash "$ROOT/test/guard-m2-fast.sh" /tmp/guard-ui "${1:-ubuntu-24.04}" 2>&1 | tail -60
echo "ADDON VM WALL $(( $(date +%s) - t0 ))s"

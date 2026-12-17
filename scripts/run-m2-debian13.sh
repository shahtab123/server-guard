#!/bin/bash
set -euo pipefail
ROOT=/mnt/d/server-guard
sed -i 's/\r$//' "$ROOT/test/guard-m2-vm.sh"
cp -f /var/tmp/guard-bin/guard-m2 /tmp/guard-m2
cp -f /var/tmp/guard-bin/vps-ready /tmp/vps-ready
chmod +x /tmp/guard-m2 /tmp/vps-ready
/tmp/guard-m2 version --json >/tmp/guard-ver.json
export GUARD_IMAGE_DIR="$ROOT/.guard-images"
export GUARD_M2_REPORT="$ROOT/tmp-reports/m2"
mkdir -p "$GUARD_M2_REPORT"
bash "$ROOT/scripts/kill-qemu-only.sh" || true
exec bash "$ROOT/test/guard-m2-vm.sh" /tmp/guard-m2 debian-13

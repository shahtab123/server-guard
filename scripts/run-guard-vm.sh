#!/bin/bash
set -euo pipefail
# Wrapper so Windows/WSL quoting cannot break the harness.
sed -i 's/\r$//' /mnt/d/server-guard/test/guard-vm-check.sh
chmod +x /mnt/d/server-guard/test/guard-vm-check.sh
pkill -x qemu-system-x86_64 2>/dev/null || true
sleep 1
test -x /tmp/guard
export GUARD_IMAGE_DIR=/tmp/guard-images
export GUARD_VM_REPORT=/tmp/guard-vm-report
mkdir -p "$GUARD_IMAGE_DIR" "$GUARD_VM_REPORT"
exec /mnt/d/server-guard/test/guard-vm-check.sh /tmp/guard "$@"

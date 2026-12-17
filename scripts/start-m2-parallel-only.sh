#!/bin/bash
set -euo pipefail
ROOT=/mnt/d/server-guard
sed -i 's/\r$//' \
  "$ROOT/test/guard-m2-fast.sh" \
  "$ROOT/scripts/run-m2-fast-parallel.sh" || true

bash "$ROOT/scripts/kill-qemu-only.sh" || true
pkill -f 'guard-m2-fast.sh' 2>/dev/null || true
pkill -f 'run-m2-fast-parallel' 2>/dev/null || true
sleep 1

# Ensure binary
if [ -f /tmp/cargo-target-m2/x86_64-unknown-linux-musl/release/guard ]; then
  cp -f /tmp/cargo-target-m2/x86_64-unknown-linux-musl/release/guard /tmp/guard-m2
elif [ -f /var/tmp/guard-bin/guard-m2 ]; then
  cp -f /var/tmp/guard-bin/guard-m2 /tmp/guard-m2
fi
chmod +x /tmp/guard-m2
cp -f /tmp/guard-m2 /var/tmp/guard-bin/guard-m2

# Goldens must already exist
for d in debian-12 debian-13 ubuntu-22.04 ubuntu-24.04; do
  [ -f "$ROOT/.guard-images/m2-golden/$d.qcow2" ] || {
    echo "missing golden $d"; exit 2
  }
done

mkdir -p "$ROOT/tmp-reports/m2-fast"
rm -f "$ROOT/tmp-reports/m2-fast/"*.rc
nohup bash "$ROOT/scripts/run-m2-fast-parallel.sh" \
  >"$ROOT/tmp-reports/m2-fast/parallel-stdout.txt" 2>&1 &
echo "STARTED PID=$!"
sleep 8
head -50 "$ROOT/tmp-reports/m2-fast/parallel-stdout.txt"
ps -ef | grep -E 'run-m2-fast|guard-m2-fast|qemu-system' | grep -v grep || true

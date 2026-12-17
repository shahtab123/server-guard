#!/bin/bash
# Build m2 golden disks one distro at a time (avoids 4×2Gi RAM thrash on ~8Gi hosts).
set -euo pipefail
ROOT=/mnt/d/server-guard
sed -i 's/\r$//' "$ROOT/test/guard-m2-fast.sh" || true
mkdir -p /var/tmp/guard-bin
if [ -f /tmp/cargo-target-m2/x86_64-unknown-linux-musl/release/guard ]; then
  cp -f /tmp/cargo-target-m2/x86_64-unknown-linux-musl/release/guard /tmp/guard-m2
elif [ -f /var/tmp/guard-bin/guard-m2 ]; then
  cp -f /var/tmp/guard-bin/guard-m2 /tmp/guard-m2
elif [ ! -f /tmp/guard-m2 ]; then
  echo "missing /tmp/guard-m2"; exit 2
fi
chmod +x /tmp/guard-m2
cp -f /tmp/guard-m2 /var/tmp/guard-bin/guard-m2

export GUARD_IMAGE_DIR=${GUARD_IMAGE_DIR:-$ROOT/.guard-images}
export GUARD_M2_REPORT=${GUARD_M2_REPORT:-$ROOT/tmp-reports/m2-fast}
# Sequential: always give the guest 2Gi so cloud-init/docker is not starved.
export GUARD_M2_RAM=2048
export GUARD_M2_GOLDEN_ONLY=1
export GUARD_GOLDEN_DIR=${GUARD_GOLDEN_DIR:-$GUARD_IMAGE_DIR/m2-golden}
mkdir -p "$GUARD_M2_REPORT" "$GUARD_GOLDEN_DIR"
ln -sfn "$GUARD_IMAGE_DIR" /tmp/guard-images

bash "$ROOT/scripts/kill-qemu-only.sh" || true

for d in debian-12 debian-13 ubuntu-22.04 ubuntu-24.04; do
  cache="$GUARD_GOLDEN_DIR/$d.qcow2"
  if [ -f "$cache" ] && [ "${GUARD_M2_REBUILD_GOLDEN:-0}" != 1 ]; then
    echo "skip $d (cache exists $cache)"
    continue
  fi
  echo "===== building golden $d ====="
  bash "$ROOT/test/guard-m2-fast.sh" /tmp/guard-m2 "$d" \
    >"$GUARD_M2_REPORT/$d-golden.txt" 2>&1
  echo "OK golden $d ($(du -h "$cache" | awk '{print $1}'))"
  bash "$ROOT/scripts/kill-qemu-only.sh" || true
done

ls -lh "$GUARD_GOLDEN_DIR"
echo "ALL GOLDEN CACHES READY"

#!/bin/bash
# Re-run only Ubuntu distros in parallel (Debian already green).
set -euo pipefail
ROOT=/mnt/d/server-guard
sed -i 's/\r$//' "$ROOT/test/guard-m2-fast.sh" || true
cp -f /var/tmp/guard-bin/guard-m2 /tmp/guard-m2
chmod +x /tmp/guard-m2
export GUARD_IMAGE_DIR=${GUARD_IMAGE_DIR:-$ROOT/.guard-images}
export GUARD_M2_REPORT=${GUARD_M2_REPORT:-$ROOT/tmp-reports/m2-fast}
export GUARD_M2_RAM=${GUARD_M2_RAM:-2048}
mkdir -p "$GUARD_M2_REPORT"
ln -sfn "$GUARD_IMAGE_DIR" /tmp/guard-images
bash "$ROOT/scripts/kill-qemu-only.sh" || true

wall0=$(date +%s)
echo "M2 fast ubuntu-only start $(date -u +%Y-%m-%dT%H:%M:%SZ)"
pids=()
for d in ubuntu-22.04 ubuntu-24.04; do
  (
    bash "$ROOT/test/guard-m2-fast.sh" /tmp/guard-m2 "$d" \
      >"$GUARD_M2_REPORT/$d-run.txt" 2>&1
    echo $? >"$GUARD_M2_REPORT/$d.rc"
  ) &
  pids+=($!)
  echo "started $d pid ${pids[-1]}"
done

fail=0
for i in "${!pids[@]}"; do
  d=$(echo ubuntu-22.04 ubuntu-24.04 | awk -v n=$((i+1)) '{print $n}')
  if wait "${pids[$i]}"; then
    echo "OK wait $d"
  else
    echo "FAIL wait $d"
    fail=1
  fi
done
wall1=$(date +%s)
echo "WALL $((wall1 - wall0))s"
for d in ubuntu-22.04 ubuntu-24.04; do
  echo "--- $d rc=$(cat "$GUARD_M2_REPORT/$d.rc" 2>/dev/null || echo ?) ---"
  cat "$GUARD_M2_REPORT/$d/timings.txt" 2>/dev/null || true
  if [ "$(cat "$GUARD_M2_REPORT/$d.rc" 2>/dev/null || echo 1)" != 0 ]; then
    tail -n 30 "$GUARD_M2_REPORT/$d-run.txt" || true
    fail=1
  fi
done
[ "$fail" -eq 0 ]
echo "UBUNTU BOTH OK"

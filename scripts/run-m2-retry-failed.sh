#!/bin/bash
# Re-run distros that failed; use 2048MB when alone / few.
set -euo pipefail
ROOT=/mnt/d/server-guard
sed -i 's/\r$//' "$ROOT/test/guard-m2-fast.sh" || true
bash "$ROOT/scripts/kill-qemu-only.sh" || true

cp -f /var/tmp/guard-bin/guard-m2 /tmp/guard-m2
chmod +x /tmp/guard-m2
export GUARD_IMAGE_DIR=$ROOT/.guard-images
export GUARD_M2_REPORT=$ROOT/tmp-reports/m2-fast
export GUARD_M2_RAM=${GUARD_M2_RAM:-2048}
export GUARD_GOLDEN_DIR=$GUARD_IMAGE_DIR/m2-golden
ln -sfn "$GUARD_IMAGE_DIR" /tmp/guard-images
mkdir -p "$GUARD_M2_REPORT"

dists=("$@")
if [ "${#dists[@]}" -eq 0 ]; then
  dists=(debian-12 debian-13 ubuntu-22.04 ubuntu-24.04)
fi

wall0=$(date +%s)
pids=()
for d in "${dists[@]}"; do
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
  d=${dists[$i]}
  if wait "${pids[$i]}"; then
    echo "OK wait $d"
  else
    echo "FAIL wait $d"
    fail=1
  fi
done
wall1=$(date +%s)
echo "WALL $((wall1 - wall0))s"
for d in "${dists[@]}"; do
  echo "--- $d rc=$(cat "$GUARD_M2_REPORT/$d.rc" 2>/dev/null || echo missing) ---"
  cat "$GUARD_M2_REPORT/$d/timings.txt" 2>/dev/null || true
  if [ "$(cat "$GUARD_M2_REPORT/$d.rc" 2>/dev/null || echo 1)" != 0 ]; then
    tail -n 50 "$GUARD_M2_REPORT/$d-run.txt" || true
    fail=1
  fi
done
{
  echo "# M2 retry results"
  echo "Wall: $((wall1 - wall0))s"
  for d in "${dists[@]}"; do
    echo "## $d (rc=$(cat "$GUARD_M2_REPORT/$d.rc" 2>/dev/null || echo ?))"
    cat "$GUARD_M2_REPORT/$d/timings.txt" 2>/dev/null || echo "(none)"
    echo
  done
} >"$GUARD_M2_REPORT/NOTES.md"
[ "$fail" -eq 0 ] || exit 1
echo "ALL OK"

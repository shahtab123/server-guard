#!/bin/bash
# Run guard-m2-fast.sh on four distros in parallel. Wall clock target <20m.
set -euo pipefail
ROOT=/mnt/d/server-guard
sed -i 's/\r$//' "$ROOT/test/guard-m2-fast.sh" "$ROOT/scripts/kill-qemu-only.sh" || true

# Binary on Linux fs only.
mkdir -p /var/tmp/guard-bin
if [ -f /tmp/cargo-target-m2/x86_64-unknown-linux-musl/release/guard ]; then
  cp -f /tmp/cargo-target-m2/x86_64-unknown-linux-musl/release/guard /tmp/guard-m2
elif [ -f /var/tmp/guard-bin/guard-m2 ]; then
  cp -f /var/tmp/guard-bin/guard-m2 /tmp/guard-m2
else
  echo "missing /tmp/guard-m2 — rebuild first"; exit 2
fi
chmod +x /tmp/guard-m2
cp -f /tmp/guard-m2 /var/tmp/guard-bin/guard-m2
/tmp/guard-m2 version --json >/tmp/guard-ver.json

export GUARD_IMAGE_DIR=${GUARD_IMAGE_DIR:-$ROOT/.guard-images}
export GUARD_M2_REPORT=${GUARD_M2_REPORT:-$ROOT/tmp-reports/m2-fast}
export GUARD_GOLDEN_DIR=${GUARD_GOLDEN_DIR:-$GUARD_IMAGE_DIR/m2-golden}
# Prefer 2048 when the host can hold 4 guests; otherwise 1536 so parallel fits ~8Gi WSL.
if [ -z "${GUARD_M2_RAM:-}" ]; then
  avail_mib=$(awk '/MemAvailable:/ {print int($2/1024)}' /proc/meminfo)
  if [ "${avail_mib:-0}" -ge 10000 ]; then
    GUARD_M2_RAM=2048
  else
    GUARD_M2_RAM=1536
  fi
fi
export GUARD_M2_RAM
mkdir -p "$GUARD_M2_REPORT" "$GUARD_GOLDEN_DIR"
ln -sfn "$GUARD_IMAGE_DIR" /tmp/guard-images

# Golden first-boot is heavy; build caches sequentially if any distro is missing.
need_golden=0
for d in debian-12 debian-13 ubuntu-22.04 ubuntu-24.04; do
  [ -f "$GUARD_GOLDEN_DIR/$d.qcow2" ] || need_golden=1
done
if [ "$need_golden" = 1 ]; then
  echo "missing golden cache(s) — building sequentially first"
  bash "$ROOT/scripts/build-m2-golden-cache.sh"
fi

bash "$ROOT/scripts/kill-qemu-only.sh" || true

wall0=$(date +%s)
echo "M2 fast parallel start $(date -u +%Y-%m-%dT%H:%M:%SZ) RAM=${GUARD_M2_RAM}"

pids=()
for d in debian-12 debian-13 ubuntu-22.04 ubuntu-24.04; do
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
  d=$(echo debian-12 debian-13 ubuntu-22.04 ubuntu-24.04 | awk -v n=$((i+1)) '{print $n}')
  if wait "${pids[$i]}"; then
    echo "OK wait $d"
  else
    echo "FAIL wait $d"
    fail=1
  fi
done

wall1=$(date +%s)
echo "WALL $((wall1 - wall0))s"
echo "===== TIMINGS ====="
for d in debian-12 debian-13 ubuntu-22.04 ubuntu-24.04; do
  echo "--- $d rc=$(cat "$GUARD_M2_REPORT/$d.rc" 2>/dev/null || echo missing) ---"
  cat "$GUARD_M2_REPORT/$d/timings.txt" 2>/dev/null || echo "(no timings)"
  if [ "$(cat "$GUARD_M2_REPORT/$d.rc" 2>/dev/null || echo 1)" != 0 ]; then
    echo "---- last 40 lines of $d-run.txt ----"
    tail -n 40 "$GUARD_M2_REPORT/$d-run.txt" 2>/dev/null || true
    fail=1
  fi
done

{
  echo "# M2 fast parallel results"
  echo "Wall: $((wall1 - wall0))s"
  echo "Started: $(date -u -d @$wall0 +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u)"
  echo
  for d in debian-12 debian-13 ubuntu-22.04 ubuntu-24.04; do
    echo "## $d (rc=$(cat "$GUARD_M2_REPORT/$d.rc" 2>/dev/null || echo ?))"
    cat "$GUARD_M2_REPORT/$d/timings.txt" 2>/dev/null || echo "(none)"
    echo
  done
} >"$GUARD_M2_REPORT/NOTES.md"

[ "$fail" -eq 0 ] || exit 1
echo "ALL FOUR OK wall=$((wall1 - wall0))s"

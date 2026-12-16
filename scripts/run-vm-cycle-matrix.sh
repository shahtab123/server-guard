#!/bin/bash
# Run upstream test/vm-cycle.sh five times each for debian-12 and ubuntu-24.04.
set -euo pipefail
ROOT=/mnt/d/server-guard
sed -i 's/\r$//' "$ROOT/test/vm-cycle.sh" \
  "$ROOT/scripts/free-qemu.sh" \
  "$ROOT/scripts/run-vm-cycle-matrix.sh"
bash "$ROOT/scripts/free-qemu.sh"

BIN="${VPS_READY_BIN:-/tmp/vps-ready}"
IMGDIR="${GUARD_IMAGE_DIR:-/tmp/guard-images}"
LOGDIR="${VM_CYCLE_LOG:-/tmp/vm-cycle-logs}"
mkdir -p "$LOGDIR"
[ -x "$BIN" ] || { echo "missing $BIN"; exit 2; }

run_one() {
  distro=$1
  n=$2
  img="$IMGDIR/$distro.qcow2"
  [ -f "$img" ] || { echo "missing $img"; exit 2; }
  echo "======== vm-cycle $distro run $n/5 ========"
  bash "$ROOT/scripts/free-qemu.sh"
  export VM_SSH_PORT=$((2500 + n * 10 + ${#distro}))
  if bash "$ROOT/test/vm-cycle.sh" "$distro" "$BIN" "$img" \
      >"$LOGDIR/${distro}-${n}.log" 2>&1; then
    echo "OK $distro run $n"
    # Keep a short summary line from the log.
    grep -E '^(OK|PASS|==|FAIL)' "$LOGDIR/${distro}-${n}.log" | tail -n 20 || true
  else
    echo "FAIL $distro run $n — see $LOGDIR/${distro}-${n}.log" >&2
    tail -n 100 "$LOGDIR/${distro}-${n}.log" >&2 || true
    return 1
  fi
}

for n in 1 2 3 4 5; do
  run_one debian-12 "$n"
done
for n in 1 2 3 4 5; do
  run_one ubuntu-24.04 "$n"
done
echo "ALL vm-cycle runs OK"
ls -la "$LOGDIR"

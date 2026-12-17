#!/bin/bash
# Four more debian-12 vm-cycle runs; durable logs under tmp-reports/vm-cycle/.
set -euo pipefail
ROOT=/mnt/d/server-guard
KEEP="$ROOT/tmp-reports/vm-cycle"
NOTES="$KEEP/NOTES-debian-12-extra4.md"
mkdir -p "$KEEP" /tmp/guard-images
sed -i 's/\r$//' "$ROOT"/scripts/*.sh "$ROOT"/test/vm-cycle.sh 2>/dev/null || true

if [ ! -f /tmp/sg-fix/Cargo.toml ]; then
  echo "== restore source"
  rm -rf /tmp/sg-fix
  mkdir -p /tmp/sg-fix
  cp -a "$ROOT"/. /tmp/sg-fix/
  rm -rf /tmp/sg-fix/target /tmp/sg-fix/.git
  "$ROOT/scripts/strip-text-cr.sh" /tmp/sg-fix
fi
if [ ! -x /tmp/vps-ready ]; then
  echo "== musl build"
  bash "$ROOT/scripts/build-musl-guard.sh"
  cp -f /tmp/cargo-target-fix/x86_64-unknown-linux-musl/release/vps-ready /tmp/vps-ready
  cp -f /tmp/cargo-target-fix/x86_64-unknown-linux-musl/release/guard /tmp/guard
  chmod +x /tmp/vps-ready /tmp/guard
fi
if [ ! -f /tmp/guard-images/debian-12.qcow2 ]; then
  GUARD_IMAGE_DIR=/tmp/guard-images bash "$ROOT/scripts/download-guard-images.sh"
fi

BIN=/tmp/vps-ready
IMG=/tmp/guard-images/debian-12.qcow2
START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
printf '%s\n' \
  "# Debian 12 vm-cycle - four extra runs (milestone 2)" \
  "" \
  "Started: $START" \
  "Binary: \`$BIN\`" \
  "Image: \`$IMG\`" \
  "" \
  "Command template:" \
  '```' \
  "VM_SSH_PORT=<port> bash test/vm-cycle.sh debian-12 /tmp/vps-ready /tmp/guard-images/debian-12.qcow2" \
  '```' \
  "" \
  "## Results" \
  "" >"$NOTES"

# Do not `pkill -f qemu-system-x86`: it matches this script's own argv.
for pid in $(pgrep -x qemu-system-x86 2>/dev/null || true); do
  kill "$pid" 2>/dev/null || true
done
sleep 2

run_one() {
  n=$1
  port=$((2600 + n))
  wg=$((51900 + n))
  http=$((8400 + n))
  log="$KEEP/debian-12-extra-${n}.log"
  echo ">> debian-12 extra #$n (ssh=$port wg=$wg)"
  if VM_SSH_PORT=$port VM_WG_PORT=$wg VM_HTTP_PORT=$http \
      bash "$ROOT/test/vm-cycle.sh" debian-12 "$BIN" "$IMG" >"$log" 2>&1; then
    echo "- run $n (VM_SSH_PORT=$port VM_WG_PORT=$wg): **OK** - log \`debian-12-extra-${n}.log\`" >>"$NOTES"
    echo "OK #$n"
  else
    echo "- run $n (VM_SSH_PORT=$port VM_WG_PORT=$wg): **FAIL** - log \`debian-12-extra-${n}.log\`" >>"$NOTES"
    echo "FAIL #$n" >&2
    tail -n 40 "$log" >&2 || true
    return 1
  fi
}

# Serial: parallel QEMU user-net confirms are flaky (base-review problem 2).
fail=0
for n in 1 2 3 4; do
  run_one "$n" || fail=1
done
[ "$fail" = 0 ] || exit 1

END=$(date -u +%Y-%m-%dT%H:%M:%SZ)
printf '%s\n' "" "Finished: $END" "" "All four extra debian-12 cycles: **OK**" >>"$NOTES"
echo "ALL FOUR OK - $NOTES"

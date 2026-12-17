#!/bin/bash
# Restore build artifacts + images, then finish vm-cycle fast (2 at a time).
set -euo pipefail
ROOT=/mnt/d/server-guard
sed -i 's/\r$//' "$ROOT"/scripts/*.sh "$ROOT"/test/vm-cycle.sh "$ROOT"/test/guard-vm-check.sh 2>/dev/null || true

IMGDIR=/tmp/guard-images
LOGDIR=/tmp/vm-cycle-logs
mkdir -p "$IMGDIR" "$LOGDIR" /tmp/sg-fix

# --- source tree (LF) ---
if [ ! -f /tmp/sg-fix/Cargo.toml ]; then
  echo "== restore source"
  cp -a "$ROOT"/. /tmp/sg-fix/
  rm -rf /tmp/sg-fix/target /tmp/sg-fix/.git
  "$ROOT/scripts/strip-text-cr.sh" /tmp/sg-fix
fi

# --- musl binaries ---
need_build=0
[ -x /tmp/vps-ready ] || need_build=1
[ -x /tmp/guard ] || need_build=1
if [ "$need_build" = 1 ]; then
  echo "== musl build"
  bash "$ROOT/scripts/build-musl-guard.sh"
  cp -f /tmp/cargo-target-fix/x86_64-unknown-linux-musl/release/guard /tmp/guard
  cp -f /tmp/cargo-target-fix/x86_64-unknown-linux-musl/release/vps-ready /tmp/vps-ready
  chmod +x /tmp/guard /tmp/vps-ready
fi
file /tmp/guard /tmp/vps-ready

# --- images (pinned) ---
export GUARD_IMAGE_DIR="$IMGDIR"
bash "$ROOT/scripts/download-guard-images.sh"

# Kill leftover VMs
pkill -f qemu-system-x86 2>/dev/null || true
sleep 2

BIN=/tmp/vps-ready
run_one() {
  distro=$1
  n=$2
  ssh_port=$3
  wg_port=$4
  http_port=$5
  img="$IMGDIR/$distro.qcow2"
  log="$LOGDIR/${distro}-${n}.log"
  echo ">> start $distro #$n (ssh=$ssh_port wg=$wg_port)"
  if VM_SSH_PORT=$ssh_port VM_WG_PORT=$wg_port VM_HTTP_PORT=$http_port \
      bash "$ROOT/test/vm-cycle.sh" "$distro" "$BIN" "$img" \
      >"$log" 2>&1; then
    echo "OK $distro run $n"
  else
    echo "FAIL $distro run $n" >&2
    tail -n 60 "$log" >&2 || true
    return 1
  fi
}

# Debian-12 already passed 5/5 before /tmp wipe; re-confirm once (not 5x) to save ~1h.
# Ubuntu-24.04 never finished — run all 5, two at a time.
echo "======== debian-12 confirm (1x) ========"
run_one debian-12 1 2512 51821 8321

echo "======== ubuntu-24.04 5x (parallel pairs) ========"
fail=0
run_one ubuntu-24.04 1 2521 51831 8331 &
p1=$!
run_one ubuntu-24.04 2 2522 51832 8332 &
p2=$!
wait $p1 || fail=1
wait $p2 || fail=1
[ "$fail" = 0 ] || exit 1

run_one ubuntu-24.04 3 2523 51833 8333 &
p1=$!
run_one ubuntu-24.04 4 2524 51834 8334 &
p2=$!
wait $p1 || fail=1
wait $p2 || fail=1
[ "$fail" = 0 ] || exit 1

run_one ubuntu-24.04 5 2525 51835 8335

echo "ALL remaining vm-cycle runs OK"
ls -la "$LOGDIR"

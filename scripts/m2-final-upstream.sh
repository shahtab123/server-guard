#!/bin/bash
# Milestone 2 close-out: upstream cargo test + vm-cycle 5× each for
# debian-12 and ubuntu-24.04. Logs under tmp-reports/vm-cycle/ (durable).
set -euo pipefail
ROOT=/mnt/d/server-guard
KEEP="$ROOT/tmp-reports/vm-cycle"
IMGDIR="$ROOT/.guard-images"
mkdir -p "$KEEP" "$IMGDIR"
ln -sfn "$IMGDIR" /tmp/guard-images

# Ensure musl binaries on a Linux filesystem (/tmp wipes; prefer /var/tmp cache).
if [ -f /tmp/cargo-target-m2/x86_64-unknown-linux-musl/release/vps-ready ]; then
  cp -f /tmp/cargo-target-m2/x86_64-unknown-linux-musl/release/vps-ready /tmp/vps-ready
  cp -f /tmp/cargo-target-m2/x86_64-unknown-linux-musl/release/guard /tmp/guard-m2
elif [ -f /var/tmp/guard-bin/vps-ready ]; then
  cp -f /var/tmp/guard-bin/vps-ready /tmp/vps-ready
  cp -f /var/tmp/guard-bin/guard-m2 /tmp/guard-m2
else
  echo "missing vps-ready/guard binaries"; exit 2
fi
chmod +x /tmp/vps-ready /tmp/guard-m2
mkdir -p /var/tmp/guard-bin
cp -f /tmp/vps-ready /tmp/guard-m2 /var/tmp/guard-bin/

NOTES="$KEEP/NOTES-final-upstream.md"
{
  echo "# Milestone 2 final upstream verification"
  echo
  echo "Started: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "Binary: /tmp/vps-ready (features testing)"
  echo
} >"$NOTES"

echo "== cargo test (workspace, via docker sync tree)"
SRC=/tmp/sg-m2-final
rm -rf "$SRC"
mkdir -p "$SRC"
# Copy sources; skip heavy/ephemeral paths (Windows mount races on tmp files).
tar -C "$ROOT" --exclude=target --exclude=.git --exclude=tmp-reports \
  --exclude=.guard-images --exclude=tmp-commit-msg.txt \
  -cf - . | tar -C "$SRC" -xf -
sed -i 's/\r$//' "$ROOT/scripts/strip-text-cr.sh"
"$ROOT/scripts/strip-text-cr.sh" "$SRC"
docker run --rm \
  -v "$SRC":/src \
  -v /tmp/cargo-registry:/usr/local/cargo/registry \
  -v /tmp/cargo-git:/usr/local/cargo/git \
  -v /tmp/cargo-target-m2:/src/target \
  -w /src --entrypoint cargo rust:bookworm \
  test --workspace --features testing -- --test-threads=1 \
  2>&1 | tee "$KEEP/cargo-test-final.log" | tail -n 40
echo "- cargo test --workspace --features testing: **OK** (log cargo-test-final.log)" >>"$NOTES"

bash "$ROOT/scripts/kill-qemu-only.sh" || true

run_cycles() {
  local distro=$1
  local img="$IMGDIR/$distro.qcow2"
  local n
  for n in 1 2 3 4 5; do
    local ssh_port wg_port
    case "$distro" in
      debian-12) ssh_port=$((2800 + n)); wg_port=$((52000 + n)) ;;
      ubuntu-24.04) ssh_port=$((2900 + n)); wg_port=$((52100 + n)) ;;
    esac
    echo ">> $distro cycle #$n (ssh=$ssh_port wg=$wg_port)"
    bash "$ROOT/scripts/kill-qemu-only.sh" || true
    if VM_SSH_PORT=$ssh_port VM_WG_PORT=$wg_port \
        bash "$ROOT/test/vm-cycle.sh" "$distro" /tmp/vps-ready "$img" \
        >"$KEEP/${distro}-final-$n.log" 2>&1; then
      echo "- $distro #$n (ssh=$ssh_port wg=$wg_port): **OK** — log \`${distro}-final-$n.log\`" >>"$NOTES"
      echo "OK $distro #$n"
    else
      echo "- $distro #$n (ssh=$ssh_port wg=$wg_port): **FAIL** — log \`${distro}-final-$n.log\`" >>"$NOTES"
      echo "FAIL $distro #$n"
      return 1
    fi
  done
}

echo "== vm-cycle debian-12 ×5"
run_cycles debian-12
echo "== vm-cycle ubuntu-24.04 ×5"
run_cycles ubuntu-24.04

{
  echo
  echo "Finished: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo
  echo "All final upstream cycles: **OK**"
} >>"$NOTES"
echo "DONE — $NOTES"

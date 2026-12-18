#!/bin/bash
# Run inside WSL Debian. Boots a throwaway Ubuntu 24.04 VM from the cached golden disk (copy-on-write, the
# golden image is never changed), starts `guard ui` in it, and tunnels it to 127.0.0.1:7420 for screenshots.
# Waits until /tmp/shots-stop exists (or 20 minutes), then shuts the VM down.
set -euo pipefail
ROOT=/mnt/d/server-guard
DISTRO=${1:-ubuntu-24.04}
IMG=$ROOT/.guard-images
GOLD=$IMG/m2-golden/$DISTRO.qcow2
KEY=$IMG/m2-golden/ci_ed25519
PORT=2831
tmp=$(mktemp -d)
rm -f /tmp/shots-stop /tmp/shots-ready
cleanup() {
  [ -n "${tun:-}" ] && kill "$tun" 2>/dev/null || true
  [ -f "$tmp/qemu.pid" ] && kill "$(cat "$tmp/qemu.pid")" 2>/dev/null || true
  sleep 2; rm -rf "$tmp"
}
trap cleanup EXIT
cp -f /var/tmp/guard-bin/guard-ui "$tmp/guard"; chmod +x "$tmp/guard"
cp -f "$KEY" "$tmp/id"; chmod 600 "$tmp/id"
qemu-img create -q -f qcow2 -F qcow2 -b "$(realpath "$GOLD")" "$tmp/disk.qcow2" 20G
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2048 \
  -drive "file=$tmp/disk.qcow2,if=virtio,format=qcow2" \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:$PORT-:22 -device virtio-net-pci,netdev=net0 \
  -display none -serial file:"$tmp/console.log" -daemonize -pidfile "$tmp/qemu.pid"
SSH=(ssh -i "$tmp/id" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o BatchMode=yes -p $PORT ci@127.0.0.1)
for i in $(seq 1 60); do "${SSH[@]}" true 2>/dev/null && break; sleep 3; done
"${SSH[@]}" true || { echo "no ssh"; exit 1; }
scp -i "$tmp/id" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -P $PORT "$tmp/guard" ci@127.0.0.1:/tmp/guard
"${SSH[@]}" 'sudo install -m 0755 /tmp/guard /usr/local/bin/guard; sudo hostnamectl set-hostname web-01 2>/dev/null; sudo pkill -x guard 2>/dev/null || true; sudo rm -f /run/guard-ui.sock; sudo sh -c "setsid nohup guard ui --port 7420 >/tmp/ui.out 2>&1 </dev/null &"; sleep 3; sed -n "s/.*enter?code=\([0-9a-f]*\).*/\1/p" /tmp/ui.out | head -1' > /tmp/shots-ready
cat /tmp/shots-ready
ssh -i "$tmp/id" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -p $PORT -N -L 7420:127.0.0.1:7420 ci@127.0.0.1 &
tun=$!
echo "READY (stop by creating /tmp/shots-stop)"
for i in $(seq 1 400); do [ -f /tmp/shots-stop ] && break; sleep 3; done
echo "stopping"

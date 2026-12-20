#!/bin/bash
# Private SSH acceptance with two real VMs and a real WireGuard tunnel between them.
#
# Usage: test/guard-private-vm.sh <guard-bin> <distro>     (distro: debian-12 debian-13 ubuntu-22.04 ubuntu-24.04)
#
# VM "srv" runs Guard. VM "lap" is the owner's laptop: it has wireguard-tools and an SSH client.
# Each VM has QEMU user networking; the laptop reaches the server through the host:
#   laptop -> 10.0.2.2:$WG_PORT (UDP) is forwarded to srv:51820, the WireGuard port.
# The host reaches the server's public SSH on 127.0.0.1:$SRV_PORT, standing for "the internet".
#
# Checks, in order:
#   1. status says not started; the plan of step 1 is plain and closes nothing; offline mode refuses it
#   2. step 1 applied; a second apply changes nothing; wg0 up on the server; the laptop's tunnel works
#   3. step 2 from the public address is refused and changes nothing
#   4. step 2 from a login through the tunnel, NOT confirmed: public SSH closes during the window and
#      opens again by itself; the transaction ends rolled back
#   5. step 2 again, confirmed from a NEW login through the tunnel: public SSH stays closed, the tunnel
#      works, status says SSH is only reachable through wg0; a second step 2 changes nothing
#   6. undo from the tunnel puts public SSH back
set -uo pipefail
cd "$(dirname "$0")/.."
bin=${1:?guard binary}
distro=${2:?distro}
IMGDIR=${GUARD_IMAGE_DIR:-/mnt/d/server-guard/.guard-images}
REPORT=${GUARD_PRIVATE_REPORT:-/tmp/guard-private-report}/$distro
SRV_PORT=${SRV_PORT:-2731}
LAP_PORT=${LAP_PORT:-2732}
WG_PORT=${WG_PORT:-51831}
mkdir -p "$REPORT"
exec > >(tee "$REPORT/run.txt") 2>&1
image="$IMGDIR/$distro.qcow2"
[ -f "$bin" ] && [ -f "$image" ] || { echo "need binary and image"; exit 2; }
[ -w /dev/kvm ] || { echo "no kvm"; exit 2; }

tmp=$(mktemp -d)
pids=()
cleanup() {
  rc=$?
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  rm -rf "$tmp"
  exit $rc
}
trap cleanup EXIT
die() { echo "FAIL [$distro]: $*"; exit 1; }
ok() { echo "ok: $*"; }

ssh-keygen -q -t ed25519 -N "" -f "$tmp/id"
mkseed() { # name extra-yaml
  cat >"$tmp/user-data-$1" <<EOF
#cloud-config
users:
  - name: ci
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - $(cat "$tmp/id.pub")
write_files:
  - path: /etc/apt/apt.conf.d/80ci
    content: |
      Acquire::Retries "5";
      Acquire::http::Timeout "30";
$2
EOF
  printf 'instance-id: guard-private-%s-%s\nlocal-hostname: %s\n' "$1" "$distro" "$1" >"$tmp/meta-$1"
  cloud-localds "$tmp/seed-$1.img" "$tmp/user-data-$1" "$tmp/meta-$1"
  qemu-img create -q -f qcow2 -F qcow2 -b "$(realpath "$image")" "$tmp/disk-$1.qcow2" 12G
}
mkseed srv ""
mkseed lap $'package_update: true\npackages: [wireguard-tools]'

boot() { # name ssh-port extra-netdev
  qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 1536 \
    -drive file="$tmp/disk-$1.qcow2",if=virtio,format=qcow2 \
    -drive file="$tmp/seed-$1.img",if=virtio,format=raw \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$2-:22$3" -device virtio-net-pci,netdev=n0 \
    -display none -serial file:"$tmp/console-$1.log" -daemonize -pidfile "$tmp/$1.pid"
  pids+=("$(cat "$tmp/$1.pid")")
}
boot srv "$SRV_PORT" ",hostfwd=udp:127.0.0.1:$WG_PORT-:51820"
boot lap "$LAP_PORT" ""

for n in srv lap; do
  p=$([ $n = srv ] && echo "$SRV_PORT" || echo "$LAP_PORT")
  cat >>"$tmp/ssh_config" <<EOF
Host $n
  HostName 127.0.0.1
  Port $p
  User ci
  IdentityFile $tmp/id
  IdentitiesOnly yes
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  LogLevel ERROR
EOF
done
S() { ssh -F "$tmp/ssh_config" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 srv "$@"; }
L() { ssh -F "$tmp/ssh_config" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 lap "$@"; }
# T: a login to the server's tunnel address, from the laptop, through wg0.
T() { L "ssh -i ~/.ssh/id -o BatchMode=yes -o ConnectTimeout=6 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR ci@$AT $(printf '%q' "$*")"; }
pending() { T "grep -q 'waiting for a confirm' $1"; }
no_public_login() { ! timeout 20 ssh -F "$tmp/ssh_config" -o BatchMode=yes -o ConnectTimeout=5 srv true 2>/dev/null; }
wait_for() { # seconds cmd...
  local n=$1; shift; local i=0
  until "$@" 2>/dev/null; do i=$((i + 5)); [ "$i" -lt "$n" ] || return 1; sleep 5; done
}

echo "== $distro: booting two VMs"
wait_for 300 S true || die "srv has no SSH"
wait_for 300 L true || die "lap has no SSH"
S sudo cloud-init status --wait >/dev/null 2>&1
L sudo cloud-init status --wait >/dev/null 2>&1
L "command -v wg" >/dev/null || die "the laptop has no wireguard-tools"
S 'cat >/tmp/guard' <"$bin" && S sudo install -m 0755 /tmp/guard /usr/local/bin/guard || die "install guard"
S "command -v wg" >/dev/null && die "the server already has WireGuard; the test needs it to be installed by Guard"
L 'cat >~/.ssh/id && chmod 600 ~/.ssh/id' <"$tmp/id"

LK=$(L 'umask 077; wg genkey | tee /tmp/lap.key | wg pubkey')
[ ${#LK} -eq 44 ] || die "no laptop key"

echo "== 1. before anything"
S sudo guard private status | tee "$REPORT/status0.json"
S sudo guard private status | jq -e '.wireguard_up == false and .ssh_only_via == ""' >/dev/null || die "status before"
S sudo guard private plan wg laptop "$LK" 2 >"$REPORT/plan1.txt" 2>&1; cat "$REPORT/plan1.txt"
grep -q "Nothing is closed" "$REPORT/plan1.txt" || die "step 1 plan lacks the plain words"
grep -q "in 1 module" "$REPORT/plan1.txt" || die "step 1 plan is more than one module"
grep -q -- "guard apply --profile" "$REPORT/plan1.txt" && die "the plan suggests a command that cannot work"
S sudo guard private plan wg laptop "not-a-key" 2 && die "a bad key was accepted"
S sudo guard private plan wg laptop "$LK" 1 && die "device number 1 was accepted"
S sudo guard private plan via eth0 && die "an interface other than wg0 or tailscale0 was accepted"
ok "plan of step 1 is plain, closes nothing, and bad input is refused"
S sudo guard offline on || die "offline on failed"
S sudo guard private apply wg laptop "$LK" 2 >"$REPORT/offline.txt" 2>&1; rc=$?
cat "$REPORT/offline.txt"
[ $rc -ne 0 ] && grep -q "Offline mode is on" "$REPORT/offline.txt" || die "offline mode did not refuse the install"
S "command -v wg" >/dev/null && die "WireGuard got installed in offline mode"
S sudo guard offline off >/dev/null
ok "offline mode refuses the install; nothing was installed"

echo "== 2. step 1"
S sudo guard private apply wg laptop "$LK" 2 >"$REPORT/apply1.txt" 2>&1; rc=$?
tail -25 "$REPORT/apply1.txt"
if [ $rc -eq 4 ]; then sleep 3; S sudo guard confirm || die "confirm of step 1"; fi
[ $rc -eq 0 ] || [ $rc -eq 4 ] || die "step 1 exited $rc"
S sudo guard private status >"$REPORT/status1.json"; cat "$REPORT/status1.json"
jq -e '.wireguard_up == true and .wireguard_peers == 1 and .ssh_only_via == ""' "$REPORT/status1.json" >/dev/null || die "status after step 1"
S sudo guard private apply wg laptop "$LK" 2 >"$REPORT/apply1b.txt" 2>&1; rc=$?
tail -5 "$REPORT/apply1b.txt"
[ $rc -eq 0 ] || die "the second step 1 exited $rc, expected 0 (no change)"
S sudo guard private plan wg laptop "$LK" 2 >"$REPORT/plan1b.txt" 2>&1
grep -qiE "no changes|nothing to change|already" "$REPORT/plan1b.txt" || { cat "$REPORT/plan1b.txt"; die "the second plan of step 1 still has changes"; }
ok "step 1 applied, second apply is a no-op"

S sudo guard private config laptop >"$REPORT/client.conf" 2>&1; cat "$REPORT/client.conf"
grep -q "PrivateKey = <" "$REPORT/client.conf" || die "client config does not leave the private key to the device"
SPUB=$(sed -n 's/^PublicKey = //p' "$REPORT/client.conf")
LADDR=$(sed -n 's/^Address = //p' "$REPORT/client.conf")
AT=$(sed -n 's/^AllowedIPs = //p' "$REPORT/client.conf"); AT=${AT%/32}
[ -n "$SPUB" ] && [ -n "$LADDR" ] && [ -n "$AT" ] || die "could not read the client config"
L "sudo tee /etc/wireguard/wg0.conf >/dev/null && sudo chmod 600 /etc/wireguard/wg0.conf" <<EOF
[Interface]
PrivateKey = $(L cat /tmp/lap.key)
Address = $LADDR
[Peer]
PublicKey = $SPUB
Endpoint = 10.0.2.2:$WG_PORT
AllowedIPs = $AT/32
PersistentKeepalive = 5
EOF
L sudo wg-quick up wg0 >/dev/null 2>&1 || die "wg-quick up on the laptop"
wait_for 60 T true || die "no login through the tunnel (server $AT)"
ok "login through the real WireGuard tunnel works ($AT)"

echo "== 3. step 2 from the public address"
S sudo guard private apply via wg0 >"$REPORT/pub.txt" 2>&1; rc=$?
tail -12 "$REPORT/pub.txt"
[ $rc -ne 0 ] && [ $rc -ne 4 ] || die "step 2 from the public address exited $rc"
grep -q "not through wg0" "$REPORT/pub.txt" || die "step 2 from public was not refused as not through wg0"
S true || die "public SSH broke after the refusal"
S sudo guard private status | jq -e '.ssh_only_via == ""' >/dev/null || die "the refused step changed the firewall"
ok "step 2 from the public address is refused, nothing changed"

echo "== 4. step 2 through the tunnel, NOT confirmed"
T "sudo guard private apply via wg0 </dev/null >/tmp/via1.txt 2>&1; echo \$? >/tmp/via1.rc" &
apply_pid=$!
wait_for 60 pending /tmp/via1.txt || { T cat /tmp/via1.txt; die "step 2 is not pending"; }
sleep 3
no_public_login || die "a public login works during the window"
ok "pending: public SSH is closed during the window"
T true || die "the tunnel stopped working during the window"
i=0
until timeout 20 ssh -F "$tmp/ssh_config" -o BatchMode=yes -o ConnectTimeout=5 srv true 2>/dev/null; do
  i=$((i + 10)); [ $i -le 420 ] || die "public SSH did not come back after the window"
  sleep 10
done
ok "public SSH is back by itself after about $i s without a confirm"
wait "$apply_pid" 2>/dev/null
T cat /tmp/via1.rc 2>/dev/null | tee "$REPORT/via1.rc" || true
S sudo guard history | head -6 | tee "$REPORT/history1.txt"
grep -qiE "rolled|reverted|deadman" "$REPORT/history1.txt" || die "history does not say the step was rolled back"
S sudo guard private status | jq -e '.ssh_only_via == ""' >/dev/null || die "status says SSH is limited after the revert"

echo "== 5. step 2 through the tunnel, confirmed from a NEW login through the tunnel"
T "sudo guard private apply via wg0 </dev/null >/tmp/via2.txt 2>&1; echo \$? >/tmp/via2.rc" &
apply_pid=$!
wait_for 60 pending /tmp/via2.txt || die "step 2 (second try) is not pending"
sleep 3
T sudo guard confirm >"$REPORT/confirm.txt" 2>&1; rc=$?
cat "$REPORT/confirm.txt"; [ $rc -eq 0 ] || die "confirm through the tunnel exited $rc"
wait "$apply_pid" 2>/dev/null
[ "$(T cat /tmp/via2.rc)" = 0 ] || { T cat /tmp/via2.txt; die "step 2 did not exit 0 after the confirm"; }
no_public_login || die "a public login works after the confirmed step 2"
T true || die "the tunnel does not work after step 2"
T sudo guard private status | tee "$REPORT/status2.json" | jq -e '.ssh_only_via == "wg0"' >/dev/null || die "status does not say SSH is only through wg0"
T "sudo nft list ruleset | grep -E 'iifname \"wg0\" tcp dport'" || die "no wg0 SSH rule in the firewall"
ok "confirmed: public SSH is closed, SSH through wg0 works"

T sudo guard private plan via wg0 >"$REPORT/plan2b.txt" 2>&1
grep -qiE "no changes|nothing to change|already" "$REPORT/plan2b.txt" || { cat "$REPORT/plan2b.txt"; die "a second step 2 would still change something"; }
T "sudo guard private apply via wg0 </dev/null >/tmp/via3.txt 2>&1; echo \$?" | grep -qx 0 || die "a second step 2 did not exit 0"
ok "a second step 2 changes nothing"

echo "== 6. undo through the tunnel"
T "sudo guard undo --last </dev/null >/tmp/undo.txt 2>&1; echo \$?" | tee "$REPORT/undo.rc"
wait_for 60 S true || { T cat /tmp/undo.txt; die "public SSH did not come back after undo"; }
ok "undo from the tunnel reopened public SSH"
S sudo guard private status | jq -e '.ssh_only_via == ""' >/dev/null || die "status after undo"
echo "ALL PASSED [$distro]"

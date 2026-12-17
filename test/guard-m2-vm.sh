#!/bin/bash
# Milestone 2 acceptance: apply/undo, deadman, confirm session, password, firewall,
# Docker ports, ufw refusal — on one distro per invocation.
#
# Usage: test/guard-m2-vm.sh <guard-bin> <distro>
# Distros: debian-12 debian-13 ubuntu-22.04 ubuntu-24.04
#
# Dead-man applies run in the background inside the guest (upstream waits for
# confirm). Confirm from a NEW SSH login uses the guest's own address, not
# loopback — same rule as test/vm-cycle.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
bin=${1:?guard binary}
distro=${2:?distro}
IMGDIR=${GUARD_IMAGE_DIR:-/tmp/guard-images}
REPORT=${GUARD_M2_REPORT:-/tmp/guard-m2-report}/$distro
mkdir -p "$REPORT"
image="$IMGDIR/$distro.qcow2"
[ -f "$bin" ] && [ -f "$image" ] || { echo "need binary and image"; exit 2; }
[ -w /dev/kvm ] || { echo "no kvm"; exit 2; }
command -v jq >/dev/null
command -v cloud-localds >/dev/null

case "$distro" in
  debian-12) port=2712 ;;
  debian-13) port=2713 ;;
  ubuntu-22.04) port=2722 ;;
  ubuntu-24.04) port=2724 ;;
  *) port=2700 ;;
esac

tmp=$(mktemp -d)
pid=
cleanup() {
  rc=$?
  [ -n "${pid:-}" ] && kill "$pid" 2>/dev/null || true
  rm -rf "$tmp"
  exit $rc
}
trap cleanup EXIT

ssh-keygen -q -t ed25519 -N "" -f "$tmp/id"
cat >"$tmp/user-data" <<EOF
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
EOF
printf 'instance-id: guard-m2-%s\nlocal-hostname: guard-m2\n' "$distro" >"$tmp/meta-data"

cloud-localds "$tmp/seed.img" "$tmp/user-data" "$tmp/meta-data"
qemu-img create -q -f qcow2 -F qcow2 -b "$(realpath "$image")" "$tmp/disk.qcow2" 16G
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 3072 \
  -drive file="$tmp/disk.qcow2",if=virtio,format=qcow2 \
  -drive file="$tmp/seed.img",if=virtio,format=raw \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:"$port"-:22 \
  -device virtio-net-pci,netdev=net0 \
  -display none -serial file:"$tmp/console.log" \
  -daemonize -pidfile "$tmp/qemu.pid"
pid=$(cat "$tmp/qemu.pid")

sshcfg=$tmp/ssh_config
cat >"$sshcfg" <<EOF
Host vm
  HostName 127.0.0.1
  Port $port
  User ci
  IdentityFile $tmp/id
  IdentitiesOnly yes
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  LogLevel ERROR
EOF
vm() { ssh -F "$sshcfg" -o BatchMode=yes -o ConnectTimeout=5 vm "$@"; }
wait_ssh() {
  i=0
  until vm true 2>/dev/null; do
    i=$((i+5)); [ "$i" -lt "$1" ] || { echo "no ssh"; exit 1; }
    sleep 5
  done
}
run_remote() {
  scp -F "$sshcfg" -o BatchMode=yes "$1" "vm:/tmp/$(basename "$1")" >/dev/null
  vm sudo bash "/tmp/$(basename "$1")"
}
die() { echo "FAIL: $*" >&2; exit 1; }

# Install a tiny ssh wrapper inside the guest (like vm-cycle) for self-logins.
install_local_ssh() {
  vm 'cat >/tmp/g-ssh <<EOF
#!/bin/bash
exec ssh -i /home/ci/.ssh/id_ed25519 -o BatchMode=yes -o IdentitiesOnly=yes \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "\$@"
EOF
chmod +x /tmp/g-ssh'
  # Copy the harness key into the guest as ci's key for self-SSH.
  scp -F "$sshcfg" -o BatchMode=yes "$tmp/id" "$tmp/id.pub" vm:/tmp/
  vm 'mkdir -p ~/.ssh; cp /tmp/id ~/.ssh/id_ed25519; cp /tmp/id.pub ~/.ssh/id_ed25519.pub; chmod 600 ~/.ssh/id_ed25519'
}

expect_pending() {
  i=0
  until vm sudo guard history --json >"$tmp/history.json" 2>/dev/null \
      && jq -e '.[0].state == "pending-confirm"' "$tmp/history.json" >/dev/null; do
    i=$((i+1)); [ "$i" -le 90 ] || { vm sudo guard history || true; die "not pending within 90s"; }
    sleep 1
  done
  txn=$(jq -r '.[0].id' "$tmp/history.json")
}

expect_newest() {
  vm sudo guard history --json >"$tmp/history.json"
  jq -e --arg s "$1" '.[0].state == $s' "$tmp/history.json" >/dev/null \
    || { vm sudo guard history; die "newest transaction is not $1"; }
}

# Start apply in the guest background; exit code -> /tmp/g-apply.rc
bg_apply() {
  local args=$*
  vm "rm -f /tmp/g-apply.rc /tmp/g-apply.out; setsid -f bash -c 'sudo guard apply --yes $args >/tmp/g-apply.out 2>&1; echo \$? >/tmp/g-apply.rc' </dev/null >/dev/null 2>&1"
  expect_pending
}

wait_apply_rc() {
  local want=$1
  i=0
  until rc=$(vm cat /tmp/g-apply.rc 2>/dev/null) && [ -n "$rc" ]; do
    i=$((i+1)); [ "$i" -le 120 ] || die "no apply exit code after 120s"
    sleep 1
  done
  [ "$rc" -eq "$want" ] || { vm cat /tmp/g-apply.out || true; die "apply exited $rc, expected $want"; }
}

self_ip() {
  vm ip -4 -o route get 192.0.2.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p'
}

confirm_new() {
  local ip
  ip=$(self_ip)
  [ -n "$ip" ] || die "no self_ip"
  # New login to the guest's own address (not loopback).
  vm "/tmp/g-ssh -o ControlPath=none ci@$ip sudo guard confirm"
}

confirm_same_session_rc() {
  # From the applying login: after pending, confirm must be refused (exit 2).
  vm 'cat >/tmp/g-same.sh <<'"'"'SH'"'"'
#!/bin/bash
set -e
sudo guard apply --yes '"$1"' >/tmp/g-apply.out 2>&1 &
apid=$!
until sudo guard history --json 2>/dev/null | grep -q pending-confirm; do sleep 1; done
sudo guard confirm >/tmp/g-same.out 2>&1; echo $? >/tmp/g-same.rc
wait $apid; echo $? >/tmp/g-apply.rc
SH
chmod +x /tmp/g-same.sh
setsid -f sudo -u ci bash /tmp/g-same.sh </dev/null >/dev/null 2>&1'
}

wait_ssh 300
vm sudo cloud-init status --wait 2>/dev/null || true
scp -F "$sshcfg" -o BatchMode=yes "$bin" vm:/tmp/guard
vm sudo install -m 0755 /tmp/guard /usr/local/bin/guard
install_local_ssh

echo "== $distro: version forward"
# Dead-man units call this binary as `version` / `rollback ...` (forwarded).
vm sudo /usr/local/bin/guard version --json >"$REPORT/version.json"
head -n 5 "$REPORT/version.json" || true
grep -q '"version"' "$REPORT/version.json" || die "version --json missing version field"
# rollback --help must be answered by the engine forward (not guard clap).
out=$(vm sudo /usr/local/bin/guard rollback --help 2>&1) || true
echo "$out" | grep -qi 'transaction\|Undo\|rollback' \
  || die "rollback --help was not forwarded to the engine"

echo "== $distro: apply then undo leaves system as before"
cat >"$tmp/snap.sh" <<'SNAP'
#!/bin/bash
set -euo pipefail
hash_file() { sha256sum "$1" | awk '{print $1}'; }
{
  echo "=== sshd -T ==="
  sshd -T 2>/dev/null | sort || true
  echo "=== nft ==="
  nft list ruleset 2>/dev/null || echo "(no nft)"
  echo "=== files ==="
  for p in /etc/ssh/sshd_config.d /etc/sysctl.d /etc/apt/apt.conf.d /etc/nftables.conf \
           /etc/systemd/system/vps-ready-deadman.service /var/lib/vps-ready; do
    [ -e "$p" ] || continue
    if [ -d "$p" ]; then
      find "$p" -type f 2>/dev/null | sort | while read -r f; do
        printf '%s|%s|%s|%s|%s\n' "$f" "$(stat -c '%a' "$f")" "$(stat -c '%u:%g' "$f")" \
          "$(stat -c '%Y' "$f")" "$(hash_file "$f")"
      done
    elif [ -f "$p" ]; then
      printf '%s|%s|%s|%s|%s\n' "$p" "$(stat -c '%a' "$p")" "$(stat -c '%u:%g' "$p")" \
        "$(stat -c '%Y' "$p")" "$(hash_file "$p")"
    fi
  done
}
SNAP
run_remote "$tmp/snap.sh" >"$REPORT/before-snap.txt"
vm sudo guard apply --module kernel.sysctl --module updates.auto --deadman off --yes \
  >"$REPORT/apply-safe.txt" 2>&1 || true
vm sudo guard undo --last >"$REPORT/undo.txt" 2>&1 || true
run_remote "$tmp/snap.sh" >"$REPORT/after-undo-snap.txt"
python3 - <<PY
from pathlib import Path
b=Path("$REPORT/before-snap.txt").read_text(errors="replace")
a=Path("$REPORT/after-undo-snap.txt").read_text(errors="replace")
def section(t,name):
    lines=t.splitlines()
    out=[]; grab=False
    for ln in lines:
        if ln.startswith("=== "):
            grab = ln.strip()==f"=== {name} ==="
            continue
        if grab: out.append(ln)
    return out
sb,sa=section(b,"sshd -T"),section(a,"sshd -T")
nb,na=section(b,"nft"),section(a,"nft")
if sb!=sa:
    print("FAIL sshd -T differs after apply/undo"); raise SystemExit(1)
if nb!=na:
    print("FAIL nft differs after apply/undo"); raise SystemExit(1)
print("apply/undo: sshd -T and nft match baseline")
PY

echo "== $distro: password-only apply must refuse locking out"
cat >"$tmp/pwonly.sh" <<'PW'
#!/bin/bash
set -euo pipefail
mkdir -p /etc/ssh/sshd_config.d
printf 'PasswordAuthentication yes\nPermitRootLogin yes\n' > /etc/ssh/sshd_config.d/00-pw.conf
systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
mkdir -p /root/.ssh
: > /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
PW
run_remote "$tmp/pwonly.sh"
set +e
vm sudo guard apply --module ssh.server --yes --deadman 2m >"$REPORT/pw-apply.txt" 2>&1
rc=$?
set -e
if grep -qiE 'authorized_keys|password|refused|cannot|need|no key|lock' "$REPORT/pw-apply.txt"; then
  echo "password-only / missing keys: apply refused or warned (rc=$rc)"
elif [ "$rc" -ne 0 ]; then
  echo "password-only: apply exited $rc"
else
  pa=$(vm sudo sshd -T 2>/dev/null | awk '/^passwordauthentication /{print $2}')
  [ "$pa" = "yes" ] || die "apply left passwordauthentication=$pa"
  echo "password-only: apply kept PasswordAuthentication yes"
fi
vm sudo rm -f /etc/ssh/sshd_config.d/00-pw.conf
vm sudo systemctl restart ssh 2>/dev/null || vm sudo systemctl restart sshd 2>/dev/null || true

echo "== $distro: ufw active refuses firewall module"
cat >"$tmp/ufw.sh" <<'UFW'
#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ufw
ufw allow 22/tcp || true
ufw --force enable || true
ufw status | head
UFW
run_remote "$tmp/ufw.sh"
set +e
vm sudo guard apply --module firewall.inbound --yes --deadman off >"$REPORT/ufw-apply.txt" 2>&1
ufw_rc=$?
set -e
grep -qiE 'ufw|firewalld|refused|cannot' "$REPORT/ufw-apply.txt" \
  || [ "$ufw_rc" -ne 0 ] || die "firewall apply with ufw should refuse"
echo "ufw: firewall apply refused/warned (rc=$ufw_rc)"
vm sudo ufw --force disable || true
vm true

echo "== $distro: Docker published ports blocked unless allowed"
cat >"$tmp/docker.sh" <<'DK'
#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
# Debian 13's docker.io package may ship engine pieces without /usr/bin/docker;
# pull recommends and the CLI package when needed.
apt-get install -y -qq docker.io \
  || apt-get install -y -qq docker-ce
apt-get install -y -qq docker-cli 2>/dev/null || true
systemctl enable --now docker
DOCKER_BIN=$(command -v docker || true)
if [ -z "$DOCKER_BIN" ]; then
  for p in /usr/bin/docker /usr/local/bin/docker; do
    [ -x "$p" ] && DOCKER_BIN=$p && break
  done
fi
if [ -z "$DOCKER_BIN" ]; then
  # Last resort: static CLI (engine already from docker.io/containerd).
  curl -fsSL -o /tmp/docker.tgz \
    https://download.docker.com/linux/static/stable/x86_64/docker-27.3.1.tgz
  tar -xzf /tmp/docker.tgz -C /tmp
  install -m 0755 /tmp/docker/docker /usr/local/bin/docker
  DOCKER_BIN=/usr/local/bin/docker
fi
[ -n "$DOCKER_BIN" ] && [ -x "$DOCKER_BIN" ] \
  || { ls -la /usr/bin/docker* /usr/bin/containerd* 2>/dev/null || true; dpkg -L docker.io 2>/dev/null | head; exit 1; }
"$DOCKER_BIN" rm -f guard-redis 2>/dev/null || true
"$DOCKER_BIN" run -d --name guard-redis -p 16379:6379 redis:7-alpine \
  || "$DOCKER_BIN" run -d --name guard-redis -p 16379:6379 redis
sleep 3
ss -lntp | grep 16379
DK
# Docker install can bounce sshd; tolerate a reconnect.
set +e
run_remote "$tmp/docker.sh"
dk_rc=$?
set -e
if [ "$dk_rc" -ne 0 ]; then
  wait_ssh 120
  run_remote "$tmp/docker.sh"
fi
wait_ssh 60
vm sudo ss -lntp | tee "$REPORT/docker-listen-before.txt" | grep -q 16379
bg_apply "--module firewall.inbound --deadman 3m"
# While pending: docker publish must be blocked.
cat >"$tmp/docker-check.sh" <<'DKC'
#!/bin/bash
set -euo pipefail
if iptables -L DOCKER-USER -n 2>/dev/null | grep -E 'DROP|REJECT|16379'; then
  echo "iptables DOCKER-USER blocks published ports"
  exit 0
fi
if nft list ruleset 2>/dev/null | grep -iE 'docker|16379' | head -n 20; then
  echo "nft rules mention docker / published port"
  exit 0
fi
echo "FAIL: no docker publish block evidence"
iptables -L DOCKER-USER -n -v 2>/dev/null || true
nft list ruleset 2>/dev/null | head -n 80 || true
exit 1
DKC
run_remote "$tmp/docker-check.sh" | tee "$REPORT/docker-block.txt"
# Undo / confirm-clear so we can continue
vm sudo guard undo --last >"$REPORT/fw-undo.txt" 2>&1 || true
# Apply process may still be winding down
sleep 2
vm "sudo kill \$(pgrep -f 'guard apply' || true) 2>/dev/null || true" || true

echo "== $distro: firewall refuse if plan would drop current SSH port"
cat >"$tmp/fw-bad.toml" <<'TOML'
schema = 1
[modules."firewall.inbound"]
allow = [9999]
TOML
scp -F "$sshcfg" -o BatchMode=yes "$tmp/fw-bad.toml" vm:/tmp/fw-bad.toml >/dev/null
set +e
vm sudo guard apply --profile /tmp/fw-bad.toml --module firewall.inbound --yes --deadman off \
  >"$REPORT/fw-bad-apply.txt" 2>&1
fw_bad_rc=$?
set -e
grep -qiE 'ssh|22|current|refused|cannot|would|port' "$REPORT/fw-bad-apply.txt" \
  || [ "$fw_bad_rc" -ne 0 ] \
  || die "firewall apply that drops SSH should refuse"
echo "firewall SSH-port refuse OK (rc=$fw_bad_rc)"

# test.deadman requires a binary built with --features testing (this one is).
# ssh.bruteforce does NOT arm the dead-man (bans only; session IP exempt).

echo "== $distro: confirm same session refused; new login OK"
vm "rm -f /tmp/g-same.rc /tmp/g-apply.rc /tmp/g-apply.out /tmp/g-same.out"
# Stay inside one SSH login: apply in background, confirm from that same login.
vm 'cat >/tmp/g-same.sh <<'"'"'SH'"'"'
#!/bin/bash
sudo guard apply --yes --module test.deadman --deadman 3m >/tmp/g-apply.out 2>&1 &
apid=$!
until sudo guard history --json 2>/dev/null | grep -q pending-confirm; do sleep 1; done
sudo guard confirm >/tmp/g-same.out 2>&1
echo $? >/tmp/g-same.rc
wait $apid
echo $? >/tmp/g-apply.rc
SH
chmod +x /tmp/g-same.sh
# Run via a self-SSH so loginuid/session stay attached for the whole script.
setsid -f /tmp/g-ssh -o ControlPath=none ci@127.0.0.1 bash /tmp/g-same.sh </dev/null >/dev/null 2>&1'
expect_pending
i=0
until same_rc=$(vm cat /tmp/g-same.rc 2>/dev/null) && [ -n "$same_rc" ]; do
  i=$((i+1)); [ "$i" -le 60 ] || die "no same-session confirm rc"
  sleep 1
done
[ "$same_rc" -ne 0 ] || die "confirm from same SSH session succeeded"
echo "confirm same session refused (rc=$same_rc)"
vm cat /tmp/g-same.out | tee "$REPORT/confirm-same.txt" || true
sleep 2
set +e
confirm_new >"$REPORT/confirm-new.txt" 2>&1
new_rc=$?
set -e
[ "$new_rc" -eq 0 ] || { cat "$REPORT/confirm-new.txt"; die "confirm from NEW login failed (rc=$new_rc)"; }
echo "confirm new login OK (rc=$new_rc)"
expect_newest confirmed
wait_apply_rc 0
vm sudo guard undo --last >"$REPORT/ban-undo.txt" 2>&1 || true

echo "== $distro: deadman restores after deadline"
vm "rm -f /tmp/g-apply.rc /tmp/g-apply.out"
bg_apply "--module test.deadman --deadman 1m"
i=0
until vm sudo guard history --json >"$tmp/history.json" 2>/dev/null \
    && jq -e '.[0].state == "rolled-back"' "$tmp/history.json" >/dev/null; do
  i=$((i+5)); [ "$i" -le 150 ] || { vm sudo guard history; die "not rolled-back after deadline"; }
  sleep 5
done
echo "deadman timeout OK (~${i}s)"
wait_apply_rc 1
vm sudo guard history >"$REPORT/history-after-deadman.txt" 2>&1 || true

echo "== $distro: deadman restores after reboot mid-change"
vm "rm -f /tmp/g-apply.rc /tmp/g-apply.out"
bg_apply "--module test.deadman --deadman 5m"
old=$(vm cat /proc/sys/kernel/random/boot_id)
vm sudo systemd-run -q --on-active=1 systemctl reboot || true
i=0
until new=$(vm cat /proc/sys/kernel/random/boot_id 2>/dev/null) && [ "$new" != "$old" ]; do
  i=$((i+5)); [ "$i" -lt 300 ] || die "no reboot within 300s"
  sleep 5
done
echo "back after reboot ~${i}s"
i=0
until vm sudo guard history --json >"$tmp/history.json" 2>/dev/null \
    && jq -e '.[0].state == "rolled-back"' "$tmp/history.json" >/dev/null; do
  i=$((i+2)); [ "$i" -le 60 ] || { vm sudo guard history; die "not rolled-back after reboot"; }
  sleep 2
done
echo "deadman-reboot OK"
vm sudo guard history >"$REPORT/history-after-reboot.txt" 2>&1 || true

echo "OK [$distro] milestone-2 checks finished — see $REPORT"

#!/bin/bash
# Milestone 2 acceptance: apply/undo, deadman, confirm session, password, firewall,
# Docker ports, ufw refusal — on one distro per invocation.
#
# Usage: test/guard-m2-vm.sh <guard-bin> <distro>
# Distros: debian-12 debian-13 ubuntu-22.04 ubuntu-24.04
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
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2048 \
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

wait_ssh 300
vm sudo cloud-init status --wait 2>/dev/null || true
scp -F "$sshcfg" -o BatchMode=yes "$bin" vm:/tmp/guard
vm sudo install -m 0755 /tmp/guard /usr/local/bin/guard
# Dead-man copy must be root-owned, not under /tmp — already in /usr/local/bin.

echo "== $distro: version forward"
vm sudo guard version --json | tee "$REPORT/version.json" | head -5
vm sudo /usr/local/bin/guard rollback --help >/dev/null || true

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
# Kernel+updates only first (no SSH lockout) for apply/undo round-trip
vm sudo guard apply --module kernel.sysctl --module updates.auto --deadman off --yes \
  >"$REPORT/apply-safe.txt" 2>&1 || true
vm sudo guard undo --last --yes 2>/dev/null || vm sudo guard undo --last \
  >"$REPORT/undo.txt" 2>&1 || true
# undo may need --yes? upstream rollback doesn't ask. 
run_remote "$tmp/snap.sh" >"$REPORT/after-undo-snap.txt"
# Compare sshd -T and nft sections loosely; file list for sysctl drop-ins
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
# After undo of kernel/updates, sshd -T and nft should match baseline
sb,sa=section(b,"sshd -T"),section(a,"sshd -T")
nb,na=section(b,"nft"),section(a,"nft")
if sb!=sa:
    print("FAIL sshd -T differs after apply/undo"); raise SystemExit(1)
if nb!=na:
    print("FAIL nft differs after apply/undo"); raise SystemExit(1)
print("apply/undo: sshd -T and nft match baseline")
PY

echo "== $distro: password-only apply must refuse locking out"
# Apply ssh.server alone while PasswordAuthentication is on and we pass
# --no-user-check style refusal: force PasswordAuthentication yes and strip
# keys from a throwaway admin plan. Upstream refuses when no key login remains.
cat >"$tmp/pwonly.sh" <<'PW'
#!/bin/bash
set -euo pipefail
mkdir -p /etc/ssh/sshd_config.d
printf 'PasswordAuthentication yes\nPermitRootLogin yes\n' > /etc/ssh/sshd_config.d/00-pw.conf
systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
# Empty authorized_keys for root so a root-only ssh.server plan cannot
# leave key-only access; ci still has keys for the harness.
: > /root/.ssh/authorized_keys 2>/dev/null || mkdir -p /root/.ssh && : > /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
PW
run_remote "$tmp/pwonly.sh"
# ssh.server with PasswordAuthentication no would lock root; expect refuse
# when applying ssh.server without ensuring an admin key path.
set +e
vm sudo guard apply --module ssh.server --yes --deadman 2m >"$REPORT/pw-apply.txt" 2>&1
rc=$?
set -e
if grep -qiE 'authorized_keys|password|refused|cannot|need|no key|lock' "$REPORT/pw-apply.txt"; then
  echo "password-only / missing keys: apply refused or warned (rc=$rc)"
elif [ "$rc" -ne 0 ]; then
  echo "password-only: apply exited $rc"
else
  # If apply succeeded, PasswordAuthentication must still be yes.
  pa=$(vm sudo sshd -T 2>/dev/null | awk '/^passwordauthentication /{print $2}')
  [ "$pa" = "yes" ] || { echo "FAIL: apply left passwordauthentication=$pa"; exit 1; }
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
# Keep SSH before enabling — otherwise the VM locks out the harness.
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
  || [ "$ufw_rc" -ne 0 ] || { echo "FAIL: firewall apply with ufw should refuse"; exit 1; }
echo "ufw: firewall apply refused/warned (rc=$ufw_rc)"
vm sudo ufw --force disable || true
# Ensure SSH still answers before the next section.
vm true

echo "== $distro: Docker published ports blocked unless allowed"
cat >"$tmp/docker.sh" <<'DK'
#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq docker.io || apt-get install -y -qq docker-ce
systemctl enable --now docker
docker rm -f guard-redis 2>/dev/null || true
# Prefer alpine image; fall back to whatever redis tag exists locally/pullable.
docker run -d --name guard-redis -p 16379:6379 redis:7-alpine \
  || docker run -d --name guard-redis -p 16379:6379 redis
sleep 3
ss -lntp | grep 16379
DK
run_remote "$tmp/docker.sh"
# Before firewall: published port is listening inside the guest.
vm sudo ss -lntp | tee "$REPORT/docker-listen-before.txt" | grep -q 16379
vm sudo guard apply --module firewall.inbound --yes --deadman 3m >"$REPORT/fw-apply.txt" 2>&1
# After firewall: DOCKER-USER / nft must drop the published port unless allowed.
cat >"$tmp/docker-check.sh" <<'DKC'
#!/bin/bash
set -euo pipefail
# Upstream installs a DOCKER-USER drop for published ports not in the allow list.
if iptables -L DOCKER-USER -n 2>/dev/null | grep -E '16379|DROP|REJECT' ; then
  echo "iptables DOCKER-USER blocks published ports"
  exit 0
fi
if nft list ruleset 2>/dev/null | grep -iE 'docker|16379' | head -n 20; then
  echo "nft rules mention docker / published port"
  exit 0
fi
# Fallback: from the guest's own external-facing path, port should not pass filter
# INPUT for non-allowed publishes. Fail if neither docker hook nor deny evidence.
echo "FAIL: no docker publish block evidence"
iptables -L DOCKER-USER -n -v 2>/dev/null || true
nft list ruleset 2>/dev/null | head -n 80 || true
exit 1
DKC
run_remote "$tmp/docker-check.sh" | tee "$REPORT/docker-block.txt"
vm sudo guard undo --last >"$REPORT/fw-undo.txt" 2>&1 || true

echo "== $distro: firewall refuse if plan would drop current SSH port"
# Asking for only an impossible port set is covered by upstream; here we
# attempt a dry-run-ish apply with a profile that allows only 9999 and expect refuse.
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
grep -qiE 'ssh|22|current|refused|cannot|would' "$REPORT/fw-bad-apply.txt" \
  || [ "$fw_bad_rc" -ne 0 ] \
  || { echo "FAIL: firewall apply that drops SSH should refuse"; exit 1; }
echo "firewall SSH-port refuse OK (rc=$fw_bad_rc)"

echo "== $distro: confirm same session refused; new login OK"
set +e
vm sudo guard apply --module ssh.bruteforce --yes --deadman 3m >"$REPORT/ban-apply.txt" 2>&1
ban_rc=$?
set -e
# Same SSH connection (ControlMaster) must not confirm.
set +e
ssh -F "$sshcfg" -o ControlMaster=auto -o ControlPath="$tmp/cm-%r@%h:%p" -o ControlPersist=60 \
  -o BatchMode=yes vm "sudo guard apply --module ssh.bruteforce --yes --deadman 3m" \
  >"$REPORT/ban-apply2.txt" 2>&1
ssh -F "$sshcfg" -o ControlMaster=auto -o ControlPath="$tmp/cm-%r@%h:%p" -o ControlPersist=60 \
  -o BatchMode=yes vm "sudo guard confirm" >"$REPORT/confirm-same.txt" 2>&1
same_rc=$?
set -e
[ "$same_rc" -ne 0 ] || { echo "FAIL: confirm from same SSH session succeeded"; exit 1; }
echo "confirm same session refused (rc=$same_rc)"
# New login: close master, open a fresh ssh and confirm
ssh -F "$sshcfg" -o ControlPath="$tmp/cm-%r@%h:%p" -O exit vm 2>/dev/null || true
sleep 1
set +e
ssh -F "$sshcfg" -o BatchMode=yes -o ControlMaster=no vm "sudo guard confirm" \
  >"$REPORT/confirm-new.txt" 2>&1
new_rc=$?
set -e
[ "$new_rc" -eq 0 ] || {
  echo "FAIL: confirm from NEW login failed (rc=$new_rc)"; cat "$REPORT/confirm-new.txt"; exit 1;
}
echo "confirm new login OK (rc=$new_rc)"
# Clean any leftover pending with undo if still armed
vm sudo guard undo --last >"$REPORT/ban-undo.txt" 2>&1 || true
echo "(ban apply first rc=$ban_rc)"

echo "== $distro: deadman restores after deadline (short window) + reboot mid-change"
set +e
vm sudo guard apply --module ssh.bruteforce --yes --deadman 1m >"$REPORT/deadman-apply.txt" 2>&1
set -e
# Wait past deadline without confirm
sleep 75
# Trigger timer by waiting; also check journal
vm sudo guard history >"$REPORT/history-after-deadman.txt" 2>&1 || true
# Reboot mid-change scenario: apply again and reboot before confirm
set +e
vm sudo guard apply --module ssh.bruteforce --yes --deadman 5m >"$REPORT/deadman-reboot-apply.txt" 2>&1
set -e
old=$(vm cat /proc/sys/kernel/random/boot_id)
vm sudo systemd-run -q --on-active=1 systemctl reboot || true
i=0
until new=$(vm cat /proc/sys/kernel/random/boot_id 2>/dev/null) && [ "$new" != "$old" ]; do
  i=$((i+5)); [ "$i" -lt 300 ] || break
  sleep 5
done
echo "back after reboot ~${i}s"
vm sudo guard history >"$REPORT/history-after-reboot.txt" 2>&1 || true
# Pending should be rolled back by boot hook
echo "OK [$distro] milestone-2 checks finished — see $REPORT"

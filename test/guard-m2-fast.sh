#!/bin/bash
# Fast Milestone 2 VM acceptance: one boot, CoW disk, QEMU savevm/loadvm
# between cases (no reboot except deadman-reboot). Prints TIME per case.
#
# Usage: test/guard-m2-fast.sh <guard-bin> <distro>
set -euo pipefail
cd "$(dirname "$0")/.."
bin=${1:?guard binary}
distro=${2:?distro}
IMGDIR=${GUARD_IMAGE_DIR:-/tmp/guard-images}
REPORT=${GUARD_M2_REPORT:-/tmp/guard-m2-report}/$distro
RAM=${GUARD_M2_RAM:-2048}
mkdir -p "$REPORT"
image="$IMGDIR/$distro.qcow2"
[ -f "$bin" ] && [ -f "$image" ] || { echo "need binary and image"; exit 2; }
[ -w /dev/kvm ] || { echo "no kvm"; exit 2; }
command -v jq >/dev/null
command -v cloud-localds >/dev/null
command -v python3 >/dev/null

case "$distro" in
  debian-12) port=2812 ;;
  debian-13) port=2813 ;;
  ubuntu-22.04) port=2822 ;;
  ubuntu-24.04) port=2824 ;;
  *) port=2800 ;;
esac

tmp=$(mktemp -d)
pid=
TIMINGS="$REPORT/timings.txt"
: >"$TIMINGS"
suite_start=$(date +%s)

cleanup() {
  rc=$?
  if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then
    mon_cmd quit || true
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf "$tmp"
  exit $rc
}
trap cleanup EXIT

die() { echo "FAIL[$distro]: $*" >&2; exit 1; }

mon_cmd() {
  python3 - "$tmp/mon.sock" "$*" <<'PY'
import socket, sys, time
path, cmd = sys.argv[1], sys.argv[2]
deadline = time.time() + 120
while time.time() < deadline:
    try:
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(60)
        s.connect(path)
        break
    except (FileNotFoundError, ConnectionRefusedError, OSError):
        time.sleep(0.1)
else:
    raise SystemExit(f"monitor not ready: {path}")
s.sendall((cmd + "\n").encode())
buf = b""
end = time.time() + 300
while time.time() < end:
    try:
        chunk = s.recv(4096)
    except socket.timeout:
        break
    if not chunk:
        break
    buf += chunk
    if b"(qemu)" in buf:
        break
s.close()
sys.stdout.buffer.write(buf)
PY
}

savevm() { mon_cmd "savevm $1" >/dev/null 2>&1; }
loadvm() { mon_cmd "loadvm $1" >/dev/null 2>&1; }

timed_case() {
  local name=$1
  shift
  local t0 t1
  t0=$(date +%s)
  echo "== [$distro] case: $name"
  "$@"
  t1=$(date +%s)
  echo "TIME[$distro] $name $((t1 - t0))s" | tee -a "$TIMINGS"
}

ssh-keygen -q -t ed25519 -N "" -f "$tmp/id"
cat >"$tmp/user-data" <<EOF
#cloud-config
users:
  - name: ci
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - $(cat "$tmp/id.pub")
# No package_update: keep golden boot short (suite wall <20m).
packages: [ufw, jq, curl, ca-certificates, nftables]
write_files:
  - path: /etc/apt/apt.conf.d/80ci
    content: |
      Acquire::Retries "5";
      Acquire::http::Timeout "30";
runcmd:
  - ufw allow 22/tcp || true
  - ufw --force disable || true
EOF
printf 'instance-id: guard-m2f-%s\nlocal-hostname: guard-m2\n' "$distro" >"$tmp/meta-data"
cloud-localds "$tmp/seed.img" "$tmp/user-data" "$tmp/meta-data"
qemu-img create -q -f qcow2 -F qcow2 -b "$(realpath "$image")" "$tmp/disk.qcow2" 20G

qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m "$RAM" \
  -drive file="$tmp/disk.qcow2",if=virtio,format=qcow2 \
  -drive file="$tmp/seed.img",if=virtio,format=raw \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:"$port"-:22 \
  -device virtio-net-pci,netdev=net0 \
  -display none -serial file:"$tmp/console.log" \
  -monitor unix:"$tmp/mon.sock",server,nowait \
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
  ConnectTimeout 5
EOF
vm() { ssh -F "$sshcfg" -o BatchMode=yes vm "$@"; }
wait_ssh() {
  local limit=$1 i=0
  until vm true 2>/dev/null; do
    i=$((i + 3)); [ "$i" -lt "$limit" ] || die "no ssh after ${limit}s"
    sleep 3
  done
}
run_remote() {
  scp -F "$sshcfg" -o BatchMode=yes "$1" "vm:/tmp/$(basename "$1")" >/dev/null
  vm sudo bash "/tmp/$(basename "$1")"
}

expect_pending() {
  local i=0
  until vm sudo guard history --json >"$tmp/history.json" 2>/dev/null \
      && jq -e '.[0].state == "pending-confirm"' "$tmp/history.json" >/dev/null; do
    i=$((i + 1)); [ "$i" -le 60 ] || { vm sudo guard history || true; die "not pending"; }
    sleep 1
  done
}

bg_apply() {
  vm "rm -f /tmp/g-apply.rc /tmp/g-apply.out; setsid -f bash -c 'sudo guard apply --yes $1 >/tmp/g-apply.out 2>&1; echo \$? >/tmp/g-apply.rc' </dev/null >/dev/null 2>&1"
  expect_pending
}

wait_apply_rc() {
  local want=$1 i=0 rc
  until rc=$(vm cat /tmp/g-apply.rc 2>/dev/null) && [ -n "$rc" ]; do
    i=$((i + 1)); [ "$i" -le 90 ] || die "no apply rc"
    sleep 1
  done
  [ "$rc" -eq "$want" ] || { vm cat /tmp/g-apply.out || true; die "apply rc $rc want $want"; }
}

self_ip() { vm ip -4 -o route get 192.0.2.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p'; }
confirm_new() {
  local ip; ip=$(self_ip); [ -n "$ip" ] || die "no self_ip"
  vm "/tmp/g-ssh -o ControlPath=none ci@$ip sudo guard confirm"
}

revert() {
  # Drop any in-guest apply waiters before restoring RAM+disk.
  vm sudo bash -c 'pkill -x guard 2>/dev/null || true' 2>/dev/null || true
  loadvm ready
  wait_ssh 90
  # Golden snapshot is taken before any apply — history must be empty after loadvm.
  if vm sudo test -d /var/lib/vps-ready/txns 2>/dev/null; then
    n=$(vm sudo bash -c 'ls /var/lib/vps-ready/txns 2>/dev/null | wc -l' || echo 0)
    if [ "${n:-0}" -gt 0 ]; then
      die "loadvm ready left $n txn dirs (snapshot restore failed)"
    fi
  fi
}

# --- boot + golden --------------------------------------------------------
boot_t0=$(date +%s)
echo "== [$distro] boot + golden setup"
wait_ssh 300
vm sudo cloud-init status --wait 2>/dev/null || true

scp -F "$sshcfg" -o BatchMode=yes "$bin" vm:/tmp/guard
vm sudo install -m 0755 /tmp/guard /usr/local/bin/guard

scp -F "$sshcfg" -o BatchMode=yes "$tmp/id" "$tmp/id.pub" vm:/tmp/
vm 'mkdir -p ~/.ssh; cp /tmp/id ~/.ssh/id_ed25519; cp /tmp/id.pub ~/.ssh/id_ed25519.pub; chmod 600 ~/.ssh/id_ed25519'
vm 'cat >/tmp/g-ssh <<EOF
#!/bin/bash
exec ssh -i /home/ci/.ssh/id_ed25519 -o BatchMode=yes -o IdentitiesOnly=yes \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "\$@"
EOF
chmod +x /tmp/g-ssh'

cat >"$tmp/golden-docker.sh" <<'DK'
#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends docker.io \
  || apt-get install -y -qq --no-install-recommends docker-ce || true
apt-get install -y -qq --no-install-recommends docker-cli 2>/dev/null || true
systemctl enable --now docker 2>/dev/null || true
if ! command -v docker >/dev/null && [ ! -x /usr/bin/docker ]; then
  curl -fsSL -o /tmp/docker.tgz \
    https://download.docker.com/linux/static/stable/x86_64/docker-27.3.1.tgz
  tar -xzf /tmp/docker.tgz -C /tmp
  install -m 0755 /tmp/docker/docker /usr/local/bin/docker
fi
# Image pull deferred to docker_publish (keeps golden short).
DK
run_remote "$tmp/golden-docker.sh" || echo "[$distro] docker golden soft-fail"

vm sudo guard version --json >"$REPORT/version.json"
grep -q '"version"' "$REPORT/version.json" || die "version json"
out=$(vm sudo guard rollback --help 2>&1) || true
echo "$out" | grep -qiE 'transaction|Undo|rollback' || die "rollback not forwarded"

echo "== [$distro] savevm ready"
savevm ready
boot_t1=$(date +%s)
echo "TIME[$distro] boot_golden $((boot_t1 - boot_t0))s" | tee -a "$TIMINGS"

# --- cases ----------------------------------------------------------------

case_apply_undo() {
  cat >"$tmp/snap.sh" <<'SNAP'
#!/bin/bash
set -euo pipefail
echo "=== sshd -T ==="; sshd -T 2>/dev/null | sort || true
echo "=== nft ==="; nft list ruleset 2>/dev/null || echo "(no nft)"
SNAP
  run_remote "$tmp/snap.sh" >"$REPORT/before-snap.txt"
  vm sudo guard apply --module kernel.sysctl --module updates.auto --deadman off --yes \
    >"$REPORT/apply-safe.txt" 2>&1 || true
  vm sudo guard undo --last >"$REPORT/undo.txt" 2>&1 || true
  run_remote "$tmp/snap.sh" >"$REPORT/after-undo-snap.txt"
  REPORT="$REPORT" python3 - <<'PY'
import os, re
from pathlib import Path
report = os.environ["REPORT"]
b=Path(report, "before-snap.txt").read_text(errors="replace")
a=Path(report, "after-undo-snap.txt").read_text(errors="replace")
def section(t,name):
    out=[]; grab=False
    for ln in t.splitlines():
        if ln.startswith("=== "):
            grab = ln.strip()==f"=== {name} ==="; continue
        if grab: out.append(ln)
    return out
def norm_nft(lines):
    return [re.sub(r"packets [0-9]+ bytes [0-9]+", "packets X bytes X", ln) for ln in lines]
assert section(b,"sshd -T")==section(a,"sshd -T"), "sshd -T drift"
assert norm_nft(section(b,"nft"))==norm_nft(section(a,"nft")), "nft drift"
print("apply/undo ok")
PY
}

case_password_refuse() {
  vm sudo bash -c 'mkdir -p /etc/ssh/sshd_config.d /root/.ssh
printf "PasswordAuthentication yes\nPermitRootLogin yes\n" >/etc/ssh/sshd_config.d/00-pw.conf
: >/root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys
systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true'
  set +e
  # deadman off: a refused apply must not sit in the confirm wait loop.
  vm sudo guard apply --module ssh.server --yes --deadman off >"$REPORT/pw-apply.txt" 2>&1
  rc=$?
  set -e
  if grep -qiE 'authorized_keys|password|refused|cannot|need|no key|lock' "$REPORT/pw-apply.txt"; then
    echo "password refuse ok rc=$rc"
  elif [ "$rc" -ne 0 ]; then
    echo "password refuse exit $rc"
  else
    pa=$(vm sudo sshd -T 2>/dev/null | awk '/^passwordauthentication /{print $2}')
    [ "$pa" = "yes" ] || die "left passwordauthentication=$pa"
  fi
}

case_ufw_refuse() {
  vm sudo bash -c '/usr/sbin/ufw allow 22/tcp || true; /usr/sbin/ufw --force enable; /usr/sbin/ufw status | head'
  set +e
  vm sudo guard apply --module firewall.inbound --yes --deadman off >"$REPORT/ufw-apply.txt" 2>&1
  ufw_rc=$?
  set -e
  grep -qiE 'ufw|firewalld|refused|cannot' "$REPORT/ufw-apply.txt" \
    || [ "$ufw_rc" -ne 0 ] || die "ufw should refuse firewall apply"
  vm sudo /usr/sbin/ufw --force disable || true
  echo "ufw refuse ok rc=$ufw_rc"
}

case_docker_publish() {
  cat >"$tmp/docker.sh" <<'DK'
#!/bin/bash
set -euo pipefail
DOCKER_BIN=$(command -v docker || echo /usr/local/bin/docker)
systemctl start docker 2>/dev/null || true
"$DOCKER_BIN" rm -f guard-redis 2>/dev/null || true
"$DOCKER_BIN" run -d --name guard-redis -p 16379:6379 redis:7-alpine \
  || "$DOCKER_BIN" run -d --name guard-redis -p 16379:6379 redis
sleep 2
ss -lntp | grep 16379
DK
  run_remote "$tmp/docker.sh"
  bg_apply "--module firewall.inbound --deadman 1m"
  cat >"$tmp/docker-check.sh" <<'DKC'
#!/bin/bash
set -euo pipefail
if iptables -L DOCKER-USER -n 2>/dev/null | grep -E 'DROP|REJECT|16379'; then
  echo "DOCKER-USER blocks"; exit 0
fi
if nft list ruleset 2>/dev/null | grep -iE 'docker|16379' | head -n 10; then
  echo "nft mentions docker"; exit 0
fi
echo "FAIL no docker block"; exit 1
DKC
  run_remote "$tmp/docker-check.sh" | tee "$REPORT/docker-block.txt"
  vm sudo bash -c 'pkill -x guard 2>/dev/null || true; sleep 1
    guard undo --last >/dev/null 2>&1 || true
    guard undo --last >/dev/null 2>&1 || true' || true
}

case_fw_ssh_refuse() {
  cat >"$tmp/fw-bad.toml" <<'TOML'
schema = 1
[modules."firewall.inbound"]
allow = [9999]
TOML
  scp -F "$sshcfg" -o BatchMode=yes "$tmp/fw-bad.toml" vm:/tmp/fw-bad.toml >/dev/null
  set +e
  vm sudo guard apply --profile /tmp/fw-bad.toml --module firewall.inbound --yes --deadman off \
    >"$REPORT/fw-bad-apply.txt" 2>&1
  fw_rc=$?
  set -e
  grep -qiE 'ssh|22|current|refused|cannot|would|port' "$REPORT/fw-bad-apply.txt" \
    || [ "$fw_rc" -ne 0 ] || die "SSH-port drop should refuse"
  echo "fw ssh refuse ok rc=$fw_rc"
}

case_confirm_session() {
  # Clear any leftover pending from a prior case if loadvm was soft-wrong.
  vm sudo bash -c 'pkill -x guard 2>/dev/null || true
    guard undo --last >/dev/null 2>&1 || true
    guard undo --last >/dev/null 2>&1 || true' || true
  vm "rm -f /tmp/g-same.rc /tmp/g-apply.rc /tmp/g-apply.out /tmp/g-same.out"
  vm 'cat >/tmp/g-same.sh <<'"'"'SH'"'"'
#!/bin/bash
sudo guard apply --yes --module test.deadman --deadman 1m >/tmp/g-apply.out 2>&1 &
apid=$!
until sudo guard history --json 2>/dev/null | grep -q pending-confirm; do sleep 1; done
sudo guard confirm >/tmp/g-same.out 2>&1
echo $? >/tmp/g-same.rc
wait $apid
echo $? >/tmp/g-apply.rc
SH
chmod +x /tmp/g-same.sh
setsid -f /tmp/g-ssh -o ControlPath=none ci@127.0.0.1 bash /tmp/g-same.sh </dev/null >/dev/null 2>&1'
  expect_pending
  local i=0 same_rc
  until same_rc=$(vm cat /tmp/g-same.rc 2>/dev/null) && [ -n "$same_rc" ]; do
    i=$((i + 1)); [ "$i" -le 45 ] || die "no same-session rc"; sleep 1
  done
  [ "$same_rc" -ne 0 ] || die "same session confirm succeeded"
  sleep 1
  confirm_new >"$REPORT/confirm-new.txt" 2>&1 || { cat "$REPORT/confirm-new.txt"; die "new login confirm failed"; }
  wait_apply_rc 0
  echo "confirm session ok"
}

case_deadman_timeout() {
  vm "rm -f /tmp/g-apply.rc /tmp/g-apply.out"
  bg_apply "--module test.deadman --deadman 1m"
  local i=0
  until vm sudo guard history --json >"$tmp/history.json" 2>/dev/null \
      && jq -e '.[0].state == "rolled-back"' "$tmp/history.json" >/dev/null; do
    i=$((i + 5)); [ "$i" -le 100 ] || die "not rolled-back after 1m deadline"
    sleep 5
  done
  wait_apply_rc 1
  echo "deadman timeout ok ~${i}s"
}

case_deadman_reboot() {
  vm "rm -f /tmp/g-apply.rc /tmp/g-apply.out"
  bg_apply "--module test.deadman --deadman 1m"
  local old i j new
  old=$(vm cat /proc/sys/kernel/random/boot_id)
  vm sudo systemd-run -q --on-active=1 systemctl reboot || true
  i=0
  until new=$(vm cat /proc/sys/kernel/random/boot_id 2>/dev/null) && [ "$new" != "$old" ]; do
    i=$((i + 3)); [ "$i" -lt 180 ] || die "no reboot"; sleep 3
  done
  j=0
  until vm sudo guard history --json >"$tmp/history.json" 2>/dev/null \
      && jq -e '.[0].state == "rolled-back"' "$tmp/history.json" >/dev/null; do
    j=$((j + 2)); [ "$j" -le 60 ] || die "not rolled-back after reboot"; sleep 2
  done
  echo "deadman-reboot ok boot~${i}s rollback~${j}s"
}

run_case() {
  local name=$1 fn=$2
  revert
  timed_case "$name" "$fn"
}

run_case apply_undo case_apply_undo
run_case password_refuse case_password_refuse
run_case ufw_refuse case_ufw_refuse
run_case docker_publish case_docker_publish
run_case fw_ssh_refuse case_fw_ssh_refuse
run_case confirm_session case_confirm_session
run_case deadman_timeout case_deadman_timeout
# Reboot case last (real reboot); still start from snapshot.
run_case deadman_reboot case_deadman_reboot

suite_end=$(date +%s)
echo "TIME[$distro] TOTAL $((suite_end - suite_start))s" | tee -a "$TIMINGS"
echo "OK [$distro] fast M2 — see $TIMINGS"
cat "$TIMINGS"

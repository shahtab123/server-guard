#!/bin/bash
# Milestone 1: boot official cloud images under QEMU/KVM, run guard check
# twice, prove no filesystem change, then plant/fix four problems.
#
# Usage: test/guard-vm-check.sh <guard-binary> [distro...]
# Default distros: debian-12 debian-13 ubuntu-22.04 ubuntu-24.04
#
# Images: download+verify into $GUARD_IMAGE_DIR (default /tmp/guard-images)
# using the pinned URLs/checksums from .github/workflows/vm.yml.
# Never run against the Windows host or a production server.

set -euo pipefail
cd "$(dirname "$0")/.."

usage="usage: $0 <guard-binary> [distro...]"
bin=${1:?$usage}
shift || true
[ -f "$bin" ] || { echo "binary not found: $bin" >&2; exit 2; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }
command -v qemu-system-x86_64 >/dev/null || { echo "qemu-system-x86_64 required" >&2; exit 2; }
command -v cloud-localds >/dev/null || { echo "cloud-localds required" >&2; exit 2; }
[ -w /dev/kvm ] || { echo "/dev/kvm is missing or not writable" >&2; exit 2; }

DISTROS="${*:-debian-12 debian-13 ubuntu-22.04 ubuntu-24.04}"
IMGDIR="${GUARD_IMAGE_DIR:-/tmp/guard-images}"
REPORT_ROOT="${GUARD_VM_REPORT:-/tmp/guard-vm-report}"
mkdir -p "$IMGDIR" "$REPORT_ROOT"

# Pinned official cloud images (from .github/workflows/vm.yml).
image_url() {
  case "$1" in
    ubuntu-22.04)
      echo "https://cloud-images.ubuntu.com/releases/jammy/release-20261020/ubuntu-22.04-server-cloudimg-amd64.img"
      ;;
    ubuntu-24.04)
      echo "https://cloud-images.ubuntu.com/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-amd64.img"
      ;;
    debian-12)
      echo "https://cloud.debian.org/images/cloud/bookworm/20261021-2638/debian-12-genericcloud-amd64-20261021-2638.qcow2"
      ;;
    debian-13)
      echo "https://cloud.debian.org/images/cloud/trixie/20261021-2638/debian-13-genericcloud-amd64-20261021-2638.qcow2"
      ;;
    *) echo "unknown distro: $1" >&2; return 1 ;;
  esac
}
image_sum() {
  case "$1" in
    ubuntu-22.04) echo "sha256:2099e63da0b822ef8e05e3d596c1b402eaaae658fc08ab919cb8495bfcdc488b" ;;
    ubuntu-24.04) echo "sha256:04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94" ;;
    debian-12) echo "sha512:9f181877006e8d9ca4f4554eba8729a829936f0f7d1db5e77f69b1ef0f6bc372b4d46f3dae39b10d84f9131496c2cc1d449264f26577fe934a79de5a5512a3dd" ;;
    debian-13) echo "sha512:16e0965312c56feb331049d45d2b1b5778f3f942a33d4300eedbb97527707f2bea87c0006f3e4cc7a25fadbff739c4e235a51fb9bcd1b66fd554f7f8e80ba45c" ;;
    *) return 1 ;;
  esac
}

ensure_image() {
  distro=$1
  url=$(image_url "$distro")
  sum=$(image_sum "$distro")
  path="$IMGDIR/$distro.qcow2"
  if [ ! -f "$path" ]; then
    echo "== downloading $distro" >&2
    curl -fsSL --retry 3 -o "$path.part" "$url"
    mv "$path.part" "$path"
  fi
  echo "${sum#*:}  $path" | "${sum%%:*}sum" -c >&2
  printf '%s\n' "$path"
}

run_distro() {
  distro=$1
  image=$(ensure_image "$distro")
  case "$distro" in
    debian-12) port=2312 ;;
    debian-13) port=2313 ;;
    ubuntu-22.04) port=2322 ;;
    ubuntu-24.04) port=2324 ;;
    *) port=2300 ;;
  esac

  tmp=$(mktemp -d)
  report="$REPORT_ROOT/$distro"
  mkdir -p "$report"
  pid=
  cleanup() {
    rc=$?
    if [ -n "${pid:-}" ]; then
      if [ "$rc" -ne 0 ] && [ -f "$tmp/console.log" ]; then
        echo "== $distro: last lines of serial console" >&2
        tail -n 40 "$tmp/console.log" >&2 || true
      fi
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
  }
  trap cleanup EXIT
  trap 'exit 130' INT TERM

  die() { echo "FAIL [$distro]: $*" >&2; exit 1; }

  ssh-keygen -q -t ed25519 -N "" -C guard-ci -f "$tmp/id"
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
      Acquire::https::Timeout "30";
EOF
  printf 'instance-id: guard-%s\nlocal-hostname: guard-vm\n' "$distro" >"$tmp/meta-data"

  boot() {
    if [ -n "${pid:-}" ]; then
      kill "$pid" 2>/dev/null || true
      while kill -0 "$pid" 2>/dev/null; do sleep 1; done
      pid=
    fi
    cloud-localds "$tmp/seed.img" "$tmp/user-data" "$tmp/meta-data"
    rm -f "$tmp/disk.qcow2"
    qemu-img create -q -f qcow2 -F qcow2 -b "$(realpath "$image")" "$tmp/disk.qcow2" 12G
    qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2048 \
      -drive file="$tmp/disk.qcow2",if=virtio,format=qcow2 \
      -drive file="$tmp/seed.img",if=virtio,format=raw \
      -netdev user,id=net0,hostfwd=tcp:127.0.0.1:"$port"-:22 \
      -device virtio-net-pci,netdev=net0 \
      -display none -serial file:"$tmp/console.log" \
      -daemonize -pidfile "$tmp/qemu.pid"
    pid=$(cat "$tmp/qemu.pid")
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
EOF

  vm() {
    ssh -F "$sshcfg" -o BatchMode=yes -o ConnectTimeout=5 \
      -o ServerAliveInterval=5 -o ServerAliveCountMax=3 vm "$@"
  }

  wait_ssh() {
    i=0
    until vm true 2>/dev/null; do
      i=$((i + 5)); [ "$i" -lt "$1" ] || die "no SSH after $1 s"
      sleep 5
    done
  }

  # Complex remote steps must be scp'd scripts: ssh joins argv with spaces and
  # drops quotes around `sh -c '...'`, so only the first word would run as root.
  run_remote_script() {
    local name=$1
    # Windows checkouts may leave CRLF in heredocs; strip before scp.
    sed -i 's/\r$//' "$tmp/$name"
    scp -F "$sshcfg" -o BatchMode=yes "$tmp/$name" "vm:/tmp/$name" >/dev/null
    vm sudo bash "/tmp/$name"
  }

  cat >"$tmp/inventory.sh" <<'INV'
#!/bin/sh
set -eu
hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    cksum <"$1" | awk '{print $1"-"$2}'
  fi
}
skip() {
  case "$1" in
    /var/cache/*|/var/log/*|/var/tmp/*|/var/run/*|/var/lock/*|/run/*) return 0 ;;
    /var/lib/systemd/timesync/*|/var/lib/systemd/timers/stamp-*) return 0 ;;
    /var/lib/dhcp/*|/var/lib/NetworkManager/*|/var/lib/chrony/*) return 0 ;;
    /var/lib/logrotate/status|/var/lib/update-notifier/*) return 0 ;;
    /var/lib/cloud/*|/var/lib/snapd/*|/var/lib/lxd/*|/var/snap/*) return 0 ;;
    /var/lib/landscape/*|/var/lib/ubuntu-advantage/*|/var/lib/ubuntu-release-upgrader/*) return 0 ;;
    /var/lib/command-not-found/*|/var/lib/app-info/*) return 0 ;;
    /root/snap/*|/home/*/snap/*) return 0 ;;
    /root|/home/ci|/var/lib/landscape|/var/lib/cloud|/var/lib/snapd) return 0 ;;
    *) return 1 ;;
  esac
}
# /usr is large and unchanged by `guard check`; cover /var/lib as required.
find /etc /home /root /opt /srv /var/lib 2>/dev/null \
  | sort -u \
  | while IFS= read -r p; do
      [ -e "$p" ] || continue
      skip "$p" && continue
      mode=$(stat -c "%a" "$p" 2>/dev/null || echo "?")
      uid=$(stat -c "%u" "$p" 2>/dev/null || echo "?")
      gid=$(stat -c "%g" "$p" 2>/dev/null || echo "?")
      mtime=$(stat -c "%Y" "$p" 2>/dev/null || echo "?")
      if [ -f "$p" ] && [ ! -L "$p" ]; then
        h=$(hash_file "$p" 2>/dev/null || echo "?")
        printf "%s|%s|%s|%s|%s|%s\n" "$p" "$mode" "$uid" "$gid" "$mtime" "$h"
      else
        printf "%s|%s|%s|%s|%s|DIR\n" "$p" "$mode" "$uid" "$gid" "$mtime"
      fi
    done
INV
  chmod +x "$tmp/inventory.sh"

  inventory() {
    scp -F "$sshcfg" -o BatchMode=yes "$tmp/inventory.sh" vm:/tmp/guard-inventory.sh >/dev/null
    vm sudo sh /tmp/guard-inventory.sh
  }

  echo "======== $distro: boot ========"
  boot
  wait_ssh 300
  echo "SSH up"
  # Let cloud-init / snap finish so inventory is not racing background writers.
  vm sudo cloud-init status --wait 2>/dev/null || true
  sleep 5

  scp -F "$sshcfg" -o BatchMode=yes "$bin" vm:/tmp/guard
  vm sudo install -m 0755 /tmp/guard /usr/local/bin/guard
  vm sudo guard --version || true

  echo "======== $distro: stock check x2 + no-change ========"
  inventory >"$report/before.txt"
  vm sudo guard check >"$report/check1.txt" || true
  vm sudo guard check --json >"$report/check1.json" || true
  inventory >"$report/after.txt"
  vm sudo guard check >"$report/check2.txt" || true
  vm sudo guard check --json >"$report/check2.json" || true

  if ! cmp -s "$report/before.txt" "$report/after.txt"; then
    echo "FAIL: filesystem inventory changed" >&2
    diff -u "$report/before.txt" "$report/after.txt" | head -100 >&2 || true
    die "filesystem changed by guard check"
  fi
  echo "filesystem inventory identical (hash+mode+owner+mtime)"

  python3 - "$report/check1.json" "$report/check2.json" <<'PY'
import json, sys
a=json.load(open(sys.argv[1]))
b=json.load(open(sys.argv[2]))
def key(d):
    return {
        "score": d.get("score"),
        "things_to_fix": d.get("things_to_fix"),
        "findings": [
            {"id":f["id"],"status":f["status"],"severity":f["severity"],"label":f["label"]}
            for f in d.get("findings", [])
        ],
    }
ka, kb = key(a), key(b)
if ka != kb:
    print("FAIL: two checks differed", file=sys.stderr)
    sys.exit(1)
print("identical score=%s things_to_fix=%s" % (a["score"]["value"], a["things_to_fix"]))
for f in a.get("findings", []):
    if f["id"].startswith("BRK-"):
        print("FAIL: BRK in findings:", f["id"], file=sys.stderr)
        sys.exit(1)
print("no BRK-* in findings")
PY

  echo "---- full text check1 ----"
  cat "$report/check1.txt"
  echo "---- end check1 ----"

  python3 - "$report/check1.json" <<'PY'
import json, sys
r=json.load(open(sys.argv[1]))
bad=[]
for f in r["findings"]:
    if f["id"]=="EXP-SECRET-001" and f["status"]=="fail":
        bad.append("EXP-SECRET-001 fail on stock: "+(f.get("why") or ""))
    if f["id"] in ("EXP-DB-001","EXP-ADMIN-001") and f["status"]=="fail":
        bad.append(f["id"]+" fail on stock: "+(f.get("why") or ""))
    if f["id"].startswith("BRK-"):
        bad.append("BRK in findings: "+f["id"])
if bad:
    print("\n".join(bad), file=sys.stderr)
    sys.exit(1)
print("stock: no EXP-SECRET/DB/ADMIN false fail; no BRK in findings")
PY

  echo "======== $distro: plant problems ========"
  cat >"$tmp/plant.sh" <<'PLANT'
#!/bin/bash
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
command -v nft >/dev/null || apt-get install -y -qq nftables
nft list ruleset >/dev/null

mkdir -p /etc/ssh/sshd_config.d
printf 'PasswordAuthentication yes\nKbdInteractiveAuthentication yes\n' \
  > /etc/ssh/sshd_config.d/99-guard-plant.conf
# Prefer restart so sshd -T reflects the drop-in on every distro.
systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || \
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
sshd -T 2>/dev/null | grep -i passwordauthentication || true

mkdir -p /opt/app
printf 'SECRET=planted\n' > /opt/app/.env
chmod 0644 /opt/app/.env

if ! command -v redis-server >/dev/null; then
  apt-get install -y -qq redis-server || true
fi
if command -v redis-server >/dev/null; then
  mkdir -p /etc/redis
  # Debian/Ubuntu use "bind 127.0.0.1 -::1"; force a public bind.
  if [ -f /etc/redis/redis.conf ]; then
    sed -i -E 's/^bind .+/bind 0.0.0.0/' /etc/redis/redis.conf || true
    grep -qE '^bind ' /etc/redis/redis.conf || echo 'bind 0.0.0.0' >> /etc/redis/redis.conf
    sed -i -E 's/^protected-mode .+/protected-mode no/' /etc/redis/redis.conf || true
    grep -qE '^protected-mode ' /etc/redis/redis.conf || echo 'protected-mode no' >> /etc/redis/redis.conf
  else
    printf 'bind 0.0.0.0\nprotected-mode no\nport 6379\n' > /etc/redis/redis.conf
  fi
  systemctl stop redis-server 2>/dev/null || systemctl stop redis 2>/dev/null || true
  systemctl start redis-server 2>/dev/null || systemctl start redis 2>/dev/null || \
    redis-server --bind 0.0.0.0 --port 6379 --protected-mode no --daemonize yes
  # Prove the listener is public before Guard runs.
  ss -lntp | grep 6379 || true
else
  nohup python3 -c 'import socket,time;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("0.0.0.0",6379));s.listen(5);time.sleep(3600)' >/tmp/fake-redis.log 2>&1 &
fi

cat >/tmp/guard-nft.rules <<'NFT'
flush ruleset
table inet filter {
  chain input {
    type filter hook input priority 0; policy accept;
  }
}
NFT
nft -f /tmp/guard-nft.rules

mkdir -p /etc/apt/apt.conf.d
printf 'APT::Periodic::Update-Package-Lists "0";\nAPT::Periodic::Unattended-Upgrade "0";\n' \
  > /etc/apt/apt.conf.d/20auto-upgrades

ss -lntp | head -40 || true
PLANT
  run_remote_script plant.sh

  sleep 2
  vm sudo guard check >"$report/planted.txt" || true
  vm sudo guard check --json >"$report/planted.json" || true
  echo "---- planted text ----"
  cat "$report/planted.txt"
  echo "---- end planted ----"

  python3 - "$report/planted.json" <<'PY'
import json, sys
r=json.load(open(sys.argv[1]))
by={f["id"]:f for f in r["findings"]}
missing=[]
secret=by.get("EXP-SECRET-001")
if not secret or secret["status"]!="fail":
    missing.append("EXP-SECRET-001 should fail (world-readable .env); got %s" % (secret or None))
db=by.get("EXP-DB-001")
if not db or db["status"]!="fail":
    missing.append("EXP-DB-001 should fail (redis on 0.0.0.0); got %s" % (db or None))
upd=by.get("UPD-001")
if not upd or upd["status"]!="fail":
    ups=[f for f in r["findings"] if f["id"].startswith("UPD-") and f["status"]=="fail"]
    if not ups:
        missing.append("UPD-* should fail (auto updates off)")
ssh_fail=[f for f in r["findings"] if f["id"]=="SSH-002" and f["status"]=="fail"]
if not ssh_fail:
    def blob(f):
        parts=[]
        for k in ("why","explanation","detail","seen"):
            v=f.get(k)
            if v is None: continue
            parts.append(v if isinstance(v,str) else json.dumps(v))
        return " ".join(parts)
    ssh_fail=[f for f in r["findings"] if f["id"].startswith("SSH-") and f["status"]=="fail"
              and "assword" in blob(f)]
if not ssh_fail:
    missing.append("SSH-002 should fail (password login on)")
if missing:
    print("\n".join(missing), file=sys.stderr)
    print("statuses:", {k:by[k]["status"] for k in by if k.startswith(("SSH-","EXP-","UPD-"))}, file=sys.stderr)
    sys.exit(1)
print("planted: all four problem classes reported")
PY

  echo "======== $distro: fix by hand ========"
  cat >"$tmp/fix.sh" <<'FIX'
#!/bin/bash
set -eu
rm -f /etc/ssh/sshd_config.d/99-guard-plant.conf
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
rm -f /opt/app/.env
systemctl stop redis-server 2>/dev/null || systemctl stop redis 2>/dev/null || true
pkill -f 'python3 -c' 2>/dev/null || true
if command -v fuser >/dev/null; then fuser -k 6379/tcp 2>/dev/null || true; fi
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' \
  > /etc/apt/apt.conf.d/20auto-upgrades
FIX
  run_remote_script fix.sh

  sleep 2
  vm sudo guard check >"$report/fixed.txt" || true
  vm sudo guard check --json >"$report/fixed.json" || true
  echo "---- fixed text ----"
  cat "$report/fixed.txt"
  echo "---- end fixed ----"

  python3 - "$report/planted.json" "$report/fixed.json" <<'PY'
import json, sys
p=json.load(open(sys.argv[1]))
f=json.load(open(sys.argv[2]))
pb={x["id"]:x for x in p["findings"]}
fb={x["id"]:x for x in f["findings"]}
checks_out=[]
for cid in ("EXP-SECRET-001","EXP-DB-001","UPD-001"):
    if pb.get(cid,{}).get("status")=="fail":
        st=fb.get(cid,{}).get("status","missing")
        if st=="fail":
            checks_out.append("%s still fail" % cid)
        else:
            print("%s: fail -> %s" % (cid, st))
if pb.get("SSH-002",{}).get("status")=="fail":
    st=fb.get("SSH-002",{}).get("status","missing")
    if st=="fail":
        checks_out.append("SSH-002 still fail")
    else:
        print("SSH-002: fail -> %s" % st)
if checks_out:
    print("\n".join(checks_out), file=sys.stderr)
    sys.exit(1)
print("fixed: planted problems cleared")
PY

  echo "======== $distro: OK ========"
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  pid=
  trap - EXIT
  rm -rf "$tmp"
}

for d in $DISTROS; do
  run_distro "$d"
done

echo "ALL DISTROS OK"
echo "Reports under $REPORT_ROOT"

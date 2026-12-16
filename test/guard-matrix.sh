#!/bin/sh
# Milestone 1: run `guard check` twice inside each distro container; prove the
# filesystem is unchanged (path, mode, owner, mtime, content hash) and that
# score/findings match.
#
# Usage: test/guard-matrix.sh [image...]
# Default: debian:12 debian:13 ubuntu:22.04 ubuntu:24.04
#
# Never run against the Windows host or a production server.

set -eu

ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
BINARY="${GUARD_BIN:-$ROOT/target/release/guard}"
DISTROS="${*:-debian:12 debian:13 ubuntu:22.04 ubuntu:24.04}"

if [ ! -x "$BINARY" ]; then
  echo "missing binary: $BINARY (build with: cargo build -p guard --release)" >&2
  exit 2
fi

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

compare_json() {
  python3 - "$1" "$2" <<'PY'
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
    print(ka, file=sys.stderr)
    print(kb, file=sys.stderr)
    sys.exit(1)
print("score=%s things_to_fix=%s (identical across two runs)" % (
    a["score"]["value"], a["things_to_fix"]))
PY
}

run_one() {
  image="$1"
  name="$(echo "$image" | tr ':/' '__')"
  out="$tmpdir/$name"
  mkdir -p "$out"
  echo "=== $image ==="
  docker pull -q "$image" >/dev/null

  docker run --rm \
    -v "$BINARY:/usr/local/bin/guard:ro" \
    -v "$out:/out" \
    --entrypoint /bin/sh \
    "$image" -c '
set -eu
# Prefer sha256sum; fall back to cksum if missing.
hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk "{print \$1}"
  else
    cksum <"$1" | awk "{print \$1\"-\"\$2}"
  fi
}
inventory() {
  # path|mode|uid|gid|mtime|hash_or_DIR — includes /var/lib
  find /etc /home /root /usr /var /opt /srv /var/lib 2>/dev/null \
    | grep -v -E "^/var/(cache|log|tmp|run|lock)" \
    | sort -u \
    | while IFS= read -r p; do
        [ -e "$p" ] || continue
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
}
inventory > /out/before.txt
/usr/local/bin/guard check --json > /out/1.json || true
inventory > /out/after.txt
/usr/local/bin/guard check --json > /out/2.json || true
if ! cmp -s /out/before.txt /out/after.txt; then
  echo "FAIL: filesystem inventory changed (path/mode/owner/mtime/hash)" >&2
  diff -u /out/before.txt /out/after.txt >&2 || true
  exit 1
fi
echo "filesystem inventory identical before/after check (hash+mode+owner+mtime)"
'

  compare_json "$out/1.json" "$out/2.json"
}

for d in $DISTROS; do
  run_one "$d"
done

echo "ALL OK"

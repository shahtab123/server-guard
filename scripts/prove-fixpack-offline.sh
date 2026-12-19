#!/bin/bash
# Proof run for fix packs and offline mode. Linux container only (rust:1 / Debian), as root, never a real server:
#   docker run --rm -v "$PWD":/src:ro rust:1 bash /src/scripts/prove-fixpack-offline.sh
# Builds guard, then checks each claim and prints PASS/FAIL lines and a final summary.
set -u
PASS=0; FAIL=0
ok()   { echo "PASS  $1"; PASS=$((PASS+1)); }
bad()  { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }

apt-get update -qq >/dev/null 2>&1
apt-get install -y -qq openssh-client curl >/dev/null 2>&1
cp -r /src /work && cd /work && rm -rf target
export CARGO_TARGET_DIR=/work/target
cargo build -q -p guard 2>&1 | tail -3
G=/work/target/debug/guard
[ -x "$G" ] || { echo "FAIL  build"; exit 1; }
mkdir -p /etc/guard /var/lib/guard

# ---------- fix packs ----------
D=/tmp/fp; rm -rf $D; mkdir -p $D /srv/data; cd $D
ssh-keygen -q -t ed25519 -N "" -f alice -C alice
ssh-keygen -q -t ed25519 -N "" -f mallory -C mallory
echo "alice@example.org namespaces=\"guard-fixpack\" $(cut -d' ' -f1,2 alice.pub)" > /etc/guard/fixpack-signers
echo secret > /srv/data/secret; chmod 644 /srv/data/secret
echo target > /srv/data/target; chmod 644 /srv/data/target
ln -sf /srv/data/target /srv/data/link
mk() { printf 'guard-fixpack 1\nsigner: alice@example.org\ntitle: test pack\n%s\n' "$2" > "$1"; }
mode() { stat -c %a "$1"; }

mk good.pack "tighten 0077 /srv/data/secret"
ssh-keygen -q -Y sign -f alice -n guard-fixpack good.pack
"$G" fixpack plan good.pack | tee plan.out; check "plan shows 0644 -> 0600" grep -q "0644 -> 0600" plan.out
H=$("$G" fixpack hash good.pack)
"$G" fixpack apply good.pack wronghash | grep -q "plan changed"; check "apply with a wrong hash is refused" [ "$(mode /srv/data/secret)" = 644 ]
"$G" fixpack apply good.pack "$H"; check "apply tightens the file to 600" [ "$(mode /srv/data/secret)" = 600 ]
"$G" fixpack restore; check "restore puts 644 back" [ "$(mode /srv/data/secret)" = 644 ]

# tampered: change the path after signing
cp good.pack tamper.pack; cp good.pack.sig tamper.pack.sig
sed -i 's#/srv/data/secret#/srv/data/target#' tamper.pack
out=$("$G" fixpack plan tamper.pack); echo "$out"
check "tampered pack is refused" grep -q "^Refused" <<<"$out"
"$G" fixpack apply tamper.pack "$H" >/dev/null; check "tampered pack changes nothing" [ "$(mode /srv/data/target)" = 644 ]

# unsigned
mk unsigned.pack "tighten 0077 /srv/data/secret"
out=$("$G" fixpack plan unsigned.pack); echo "$out"
check "unsigned pack is refused" grep -q "^Refused" <<<"$out"

# signed by a stranger (valid signature, key not in the signers file)
mk stranger.pack "tighten 0077 /srv/data/secret"
ssh-keygen -q -Y sign -f mallory -n guard-fixpack stranger.pack
out=$("$G" fixpack plan stranger.pack); echo "$out"
check "pack signed by an untrusted key is refused" grep -q "^Refused" <<<"$out"

# wrong namespace
mk ns.pack "tighten 0077 /srv/data/secret"
ssh-keygen -q -Y sign -f alice -n something-else ns.pack
out=$("$G" fixpack plan ns.pack); echo "$out"
check "pack signed for another purpose is refused" grep -q "^Refused" <<<"$out"

# properly signed, but names a system folder
mk sys.pack "tighten 0077 /usr/bin/ssh-keygen"
ssh-keygen -q -Y sign -f alice -n guard-fixpack sys.pack
out=$("$G" fixpack plan sys.pack); echo "$out"
check "signed pack naming a system folder is refused" grep -q "may not touch" <<<"$out"
H2=$("$G" fixpack hash sys.pack); "$G" fixpack apply sys.pack "$H2" >/dev/null
check "system file mode unchanged" [ "$(mode /usr/bin/ssh-keygen)" = 755 ]

# properly signed, names a symlink: skipped, target untouched
mk link.pack "tighten 0077 /srv/data/link"
ssh-keygen -q -Y sign -f alice -n guard-fixpack link.pack
out=$("$G" fixpack plan link.pack); echo "$out"
check "symlink is not followed (nothing to change)" grep -q "Nothing to change" <<<"$out"
H3=$("$G" fixpack hash link.pack); "$G" fixpack apply link.pack "$H3" >/dev/null
check "symlink target unchanged" [ "$(mode /srv/data/target)" = 644 ]

# a pack with a script line
mk script.pack "run rm -rf /srv/data"
ssh-keygen -q -Y sign -f alice -n guard-fixpack script.pack
out=$("$G" fixpack plan script.pack); echo "$out"
check "signed pack with a script line is refused" grep -q "unknown line" <<<"$out"

# ---------- offline mode ----------
# curl and apt-get are replaced by loggers that fail, so any network attempt by Guard is recorded.
mv /usr/bin/curl /usr/bin/curl.real
printf '#!/bin/sh\necho "curl $*" >> /tmp/net.log; cat >> /tmp/net.log\nexit 7\n' > /usr/bin/curl; chmod +x /usr/bin/curl
mv /usr/bin/apt-get /usr/bin/apt-get.real
printf '#!/bin/sh\ncase "$*" in *" -s "*|*"-s -o"*) exec /usr/bin/apt-get.real "$@";; esac\necho "apt-get $*" >> /tmp/net.log\nexit 100\n' > /usr/bin/apt-get; chmod +x /usr/bin/apt-get

printf 'channel=webhook\ntarget=https://hooks.example.com/x\nchat=-\nevents=login\n' > /etc/guard/ui-settings
mkdir -p /srv/proj; echo '{"lockfileVersion":3,"packages":{"":{},"node_modules/left-pad":{"version":"1.3.0"}}}' > /srv/proj/package-lock.json
network_things() {
  "$G" alerts --test
  "$G" updatecheck on https://example.com/version.txt >/dev/null; "$G" updatecheck now
  "$G" codewatch on /srv/proj >/dev/null; "$G" codewatch scan
  "$G" addon run install crowdsec
  "$G" updates refresh
}
# Control: with offline mode off, the same commands do reach for the network (so the log can catch them).
rm -f /tmp/net.log; "$G" offline off >/dev/null
network_things >/tmp/off.out 2>&1
check "control (offline off): alerts try the network"        grep -q "hooks.example.com" /tmp/net.log
check "control (offline off): version notice tries the network" grep -q "curl.*example.com/version" /tmp/net.log
check "control (offline off): Code watch tries the network"   grep -q "curl.*api.osv.dev" /tmp/net.log
check "control (offline off): updates refresh tries apt"      grep -q "apt-get.*update" /tmp/net.log

rm -f /tmp/net.log; "$G" offline on
network_things >/tmp/on.out 2>&1; cat /tmp/on.out
check "offline on: not one network attempt was made" [ ! -s /tmp/net.log ]
check "offline on: alerts refused"      grep -q "will not send alerts" /tmp/on.out
check "offline on: version notice refused" grep -q "will not look for a newer version" /tmp/on.out
check "offline on: Code watch refused"  grep -q "will not ask OSV" /tmp/on.out
check "offline on: add-on download refused" grep -q "will not download or update an add-on" /tmp/on.out
check "offline on: package-list refresh refused" grep -q "will not refresh the package lists" /tmp/on.out

# Still works offline: check, fixes (perms and fix packs), web page.
"$G" check --json > /tmp/check.json; rc=$?
check "offline on: guard check runs (exit 0 or 1)" [ $rc -le 1 ]
check "offline on: guard check gives a score" grep -q score /tmp/check.json
mkdir -p /etc/cron.d; echo x > /etc/cron.d/guardproof; chmod 666 /etc/cron.d/guardproof
PH=$("$G" perms hash); "$G" perms apply "$PH" >/dev/null
check "offline on: perms fix applies" [ "$(mode /etc/cron.d/guardproof)" = 644 ]
"$G" perms restore >/dev/null
check "offline on: perms fix is undone" [ "$(mode /etc/cron.d/guardproof)" = 666 ]
"$G" fixpack apply good.pack "$H" >/dev/null 2>&1; cd $D
check "offline on: fix pack still applies" [ "$(mode /srv/data/secret)" = 600 ]
"$G" fixpack restore >/dev/null

"$G" ui --port 7431 > /tmp/ui.out 2>&1 &
UIPID=$!
sleep 3
LINK=$(grep -o 'http://127.0.0.1:7431/enter?code=[a-f0-9]*' /tmp/ui.out | head -1)
code=$(/usr/bin/curl.real -s -o /dev/null -c /tmp/jar -w '%{http_code}' -L "$LINK")
page=$(/usr/bin/curl.real -s -b /tmp/jar -o /tmp/page.html -w '%{http_code}' http://127.0.0.1:7431/)
check "offline on: web page opens with its link" [ "$page" = 200 ]
check "offline on: web page shows Guard" grep -qi "guard" /tmp/page.html
kill $UIPID 2>/dev/null
[ ! -s /tmp/net.log ]; check "offline on: still no network attempt after all of the above" [ ! -s /tmp/net.log ]
"$G" offline off >/dev/null

echo "SUMMARY pass=$PASS fail=$FAIL"
echo PROOF-DONE

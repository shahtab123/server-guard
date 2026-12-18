#!/bin/bash
# Real alert delivery test in a throwaway Linux container (never a real server).
# Uses the real system curl, real TLS and a local receiver; the public names are mapped to 127.0.0.1
# inside the container only. Telegram, ntfy and webhook shapes are checked at the receiver.
set -u
N=guard-alert-test
docker rm -f $N >/dev/null 2>&1
docker run -d --name $N --hostname web-01 --entrypoint sleep debian:bookworm 600 >/dev/null || exit 1
docker exec $N sh -c 'apt-get update -qq >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl openssl python3 ca-certificates >/dev/null 2>&1; echo tools-ok'
docker cp /var/tmp/guard-bin/guard-ui $N:/usr/local/bin/guard
cat > /tmp/alert-inner.sh <<'INNER'
set -u
fail() { echo "FAIL: $*"; echo "--- receiver output"; cat /tmp/recv.out; exit 1; }
cd /tmp
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -subj "/CN=test-ca" -days 2 >/dev/null 2>&1
mk() { openssl req -newkey rsa:2048 -nodes -keyout $1.key -out $1.csr -subj "/CN=$1" >/dev/null 2>&1
  printf "subjectAltName=DNS:$1" > $1.ext
  openssl x509 -req -in $1.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out $1.crt -days 2 -extfile $1.ext >/dev/null; }
for h in alerts.example.com ntfy.example.com api.telegram.org; do mk $h; cat $h.crt > $h.pem; cat $h.key >> $h.pem; done
cp ca.crt /usr/local/share/ca-certificates/test-ca.crt && update-ca-certificates >/dev/null 2>&1
# a certificate the system does not trust
openssl req -x509 -newkey rsa:2048 -nodes -keyout bad.key -out bad.crt -subj "/CN=bad.example.com" -addext "subjectAltName=DNS:bad.example.com" -days 2 >/dev/null 2>&1
cat bad.crt bad.key > bad.pem; cp bad.pem bad.example.com.pem
echo "127.0.0.1 alerts.example.com ntfy.example.com api.telegram.org bad.example.com" >> /etc/hosts
cat > recv.py <<'PY'
import http.server, ssl, sys, json, threading
log = open("/tmp/recv.log", "a", buffering=1)
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); body = self.rfile.read(n).decode()
        log.write(json.dumps({"host": self.headers.get("Host"), "path": self.path, "ctype": self.headers.get("Content-Type"), "title": self.headers.get("Title"), "body": body}) + "\n")
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
def serve(port_pems):
    pass
# One server per certificate, picked by name via SNI on a single port.
ctxs = {}
for name in ["alerts.example.com", "ntfy.example.com", "api.telegram.org", "bad.example.com"]:
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("/tmp/%s.pem" % name); ctxs[name] = c
def sni(sock, name, ctx):
    if name in ctxs: sock.context = ctxs[name]
base = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); base.load_cert_chain("/tmp/bad.pem"); base.sni_callback = sni
s = http.server.ThreadingHTTPServer(("127.0.0.1", 443), H); s.socket = base.wrap_socket(s.socket, server_side=True)
s.serve_forever()
PY
mkdir -p /etc/guard
python3 recv.py > recv.out 2>&1 &
sleep 2
set_cfg() { printf 'purpose=personal\nchannel=%s\ntarget=%s\nchat=%s\nevents=login,port\n' "$1" "$2" "$3" > /etc/guard/ui-settings; chmod 600 /etc/guard/ui-settings; }
last() { tail -n 1 /tmp/recv.log; }

: > /tmp/recv.log
set_cfg webhook https://alerts.example.com/hook/secret-path-77 -
out=$(guard alerts --test); echo "webhook: $out"
echo "$out" | grep -q "Test alert sent" || fail "webhook not sent"
l=$(last); echo "  got: $l"
echo "$l" | grep -q '"ctype": "application/json"' || fail "webhook content type"
echo "$l" | grep -q 'Test alert' || fail "webhook body lacks the alert"
echo "$l" | grep -q 'web-01' || fail "webhook lacks host name"
echo "$l" | grep -q '/hook/secret-path-77' || fail "webhook path wrong"

set_cfg ntfy https://ntfy.example.com/topic-abc -
out=$(guard alerts --test); echo "ntfy: $out"
echo "$out" | grep -q "Test alert sent" || fail "ntfy not sent"
l=$(last); echo "  got: $l"
echo "$l" | grep -q '"title": "Guard on web-01"' || fail "ntfy Title header"
echo "$l" | grep -q '"path": "/topic-abc"' || fail "ntfy path"
echo "$l" | grep -q 'If you can read this' || fail "ntfy body"

set_cfg telegram 123456:ABCdef_ghi -1001234
out=$(guard alerts --test); echo "telegram: $out"
echo "$out" | grep -q "Test alert sent" || fail "telegram not sent"
l=$(last); echo "  got: $l"
echo "$l" | grep -q '/bot123456:ABCdef_ghi/sendMessage' || fail "telegram path"
echo "$l" | grep -q 'chat_id=-1001234' || fail "telegram chat id"
echo "$l" | grep -q 'text=Guard' || fail "telegram text"

: > /tmp/recv.log
set_cfg webhook https://bad.example.com/hook/very-secret-token-99 -
out=$(guard alerts --test); rc=$?; echo "untrusted certificate: rc=$rc out=$out"
[ $rc = 1 ] || fail "untrusted certificate did not fail"
[ ! -s /tmp/recv.log ] || fail "alert was delivered over an untrusted certificate"
echo "$out" | grep -q "very-secret-token-99" && fail "failure message leaks the address"

set_cfg webhook http://alerts.example.com/hook/plain -
out=$(guard alerts --test); rc=$?; echo "plain http: rc=$rc out=$out"
[ $rc = 1 ] || fail "plain http did not fail"
[ ! -s /tmp/recv.log ] || fail "alert was sent over plain http"

echo "ALERTS OK"
INNER
docker cp /tmp/alert-inner.sh $N:/tmp/alert-inner.sh
docker exec $N bash /tmp/alert-inner.sh
rc=$?
docker rm -f $N >/dev/null 2>&1
exit $rc

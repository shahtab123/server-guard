#!/bin/bash
# Throwaway container demo of `guard watch` (Linux container only, never the host).
docker rm -f guard-ui-shot >/dev/null 2>&1
docker run -d --name guard-ui-shot --network host -v /var/tmp/guard-bin/guard-ui:/usr/local/bin/guard:ro --entrypoint guard rust:bookworm ui --port 7421 >/dev/null
sleep 2
docker exec guard-ui-shot sh -c '
apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq iproute2 curl >/dev/null 2>&1
mkdir -p /etc/guard
printf "purpose=website\nchannel=ntfy\ntarget=https://ntfy.invalid/guard-test\nchat=\nevents=login,port,disk,cpu\n" > /etc/guard/ui-settings
chmod 600 /etc/guard/ui-settings
echo "--- look 1 (baseline)"; guard watch --once; echo "exit=$?"
(sleep 60 | nc -l -p 4444 >/dev/null 2>&1 &) 2>/dev/null
(python3 -m http.server 4444 >/dev/null 2>&1 &) 2>/dev/null
sleep 2
echo "--- look 2 (new port; send must fail: .invalid host)"; guard watch --once; echo "exit=$?"
echo "--- look 3 (failed send is retried)"; guard watch --once; echo "exit=$?"
ls -l /var/lib/guard
echo "--- test alert"; guard alerts --test; echo "exit=$?"
'
docker logs guard-ui-shot 2>&1 | grep enter

#!/bin/bash
# Throwaway container demo of decoys and the fake AI service (Linux container only, never the host).
docker rm -f guard-ui-shot >/dev/null 2>&1
docker run -d --name guard-ui-shot --network host -v /var/tmp/guard-bin/guard-ui:/usr/local/bin/guard:ro --entrypoint guard rust:bookworm ui --port 7421 >/dev/null
sleep 2
docker exec guard-ui-shot sh -c '
apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq curl iproute2 >/dev/null 2>&1
mkdir -p /etc/guard /root/.aws /root/.ssh /var/www
printf "purpose=ai\nchannel=ntfy\ntarget=https://ntfy.invalid/guard-test\nchat=\nevents=login,decoy\n" > /etc/guard/ui-settings
chmod 600 /etc/guard/ui-settings
guard decoys plant
(guard watch --interval 10 >/tmp/watch.log 2>&1 &)
guard decoys ai-on
sleep 14
echo "--- listening"; ss -tln | grep 11434
echo "--- probes"
curl -s http://127.0.0.1:11434/; echo
curl -s http://127.0.0.1:11434/api/tags; echo
curl -s -X POST -d "{}" http://127.0.0.1:11434/api/generate; echo
echo "--- read a decoy"; head -c 40 /root/.env.backup; echo
sleep 14
echo "--- findings"; cat /var/lib/guard/decoy-findings /var/lib/guard/trap-findings
echo "--- state"; cat /var/lib/guard/trap-state; ps -eo user,comm | grep guard
'
docker logs guard-ui-shot 2>&1 | grep enter

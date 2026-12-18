#!/bin/bash
# Throwaway container demo of the machine-speed alarm (Linux container only).
docker rm -f guard-ui-shot >/dev/null 2>&1
docker run -d --name guard-ui-shot --network host -v /var/tmp/guard-bin/guard-ui:/usr/local/bin/guard:ro --entrypoint guard rust:bookworm ui --port 7421 >/dev/null
sleep 2
docker exec guard-ui-shot sh -c '
mkdir -p /etc/guard
printf "purpose=website\nchannel=ntfy\ntarget=https://ntfy.invalid/guard-test\nchat=\nevents=login,speed\n" > /etc/guard/ui-settings
chmod 600 /etc/guard/ui-settings
guard speed set 6 1
(guard watch --interval 10 >/tmp/watch.log 2>&1 &)
sleep 4
echo "--- a person-speed login user (uid 1000) running many shells: must NOT alarm"
setpriv --reuid=1000 --regid=1000 --clear-groups bash -c "for i in \$(seq 1 9); do sh -c \"sleep 2\" & sleep 0.3; done; wait"
sleep 3; echo "findings so far:"; cat /var/lib/guard/speed-findings 2>&1 | head -2
echo "--- web user www-data starting 9 shells in 3 seconds"
setpriv --reuid=33 --regid=33 --clear-groups bash -c "for i in \$(seq 1 9); do sh -c \"sleep 2\" & sleep 0.3; done; wait"
sleep 3
echo "--- findings"; cat /var/lib/guard/speed-findings
echo "--- watcher log"; cat /tmp/watch.log
'
docker logs guard-ui-shot 2>&1 | grep enter

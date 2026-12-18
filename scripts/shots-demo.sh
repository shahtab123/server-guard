#!/bin/bash
# Throwaway container for documentation screenshots (Linux container only, never a real server).
docker rm -f guard-ui-shot >/dev/null 2>&1
docker run -d --name guard-ui-shot --hostname web-01 --network host --entrypoint sleep rust:bookworm 3000 >/dev/null
docker exec guard-ui-shot sh -c 'apt-get update -qq >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server iproute2 nftables systemd >/dev/null 2>&1; echo installed'
docker cp /var/tmp/guard-bin/guard-ui guard-ui-shot:/usr/local/bin/guard
docker exec -d guard-ui-shot sh -c 'guard ui --port 7421 > /tmp/ui.log 2>&1'
sleep 3
docker exec guard-ui-shot sh -c 'cat /proc/1/comm' >/dev/null
docker exec guard-ui-shot grep enter /tmp/ui.log

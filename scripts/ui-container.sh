#!/bin/bash
# Throwaway container with the UI for design review and add-on tests (Linux container only, never the host).
docker rm -f guard-ui-shot >/dev/null 2>&1
docker run -d --name guard-ui-shot --network host -v /var/tmp/guard-bin/guard-ui:/usr/local/bin/guard:ro --entrypoint guard rust:bookworm ui --port 7421 >/dev/null
sleep 2
docker exec guard-ui-shot sh -c 'apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq curl iproute2 nftables >/dev/null 2>&1; echo ready'
docker logs guard-ui-shot 2>&1 | grep enter

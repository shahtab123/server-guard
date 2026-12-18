#!/bin/bash
# Throwaway container demo of the Updates page (Linux container only).
docker rm -f guard-ui-shot >/dev/null 2>&1
docker run -d --name guard-ui-shot --network host -v /var/tmp/guard-bin/guard-ui:/usr/local/bin/guard:ro --entrypoint guard rust:bookworm ui --port 7421 >/dev/null
sleep 2
docker exec guard-ui-shot sh -c 'echo reboot > /var/run/reboot-required; guard updates status | head -c 600; echo'
docker logs guard-ui-shot 2>&1 | grep enter

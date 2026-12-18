#!/bin/bash
docker exec guard-ui-shot sh -c 'cat /etc/guard/speed-limit; guard speed set 2 5; guard speed set 20 99; guard speed status | head -c 90'

#!/bin/bash
set -eu
# Process name is truncated to 15 chars (qemu-system-x86); -x on full name misses it.
pkill -f qemu-system-x86 2>/dev/null || true
sleep 2
for p in 2312 2313 2322 2324 2222; do
  fuser -k "${p}/tcp" 2>/dev/null || true
done
sleep 1
ss -ltnp | grep -E '2312|2313|2322|2324|2222' || echo "ports free"
pgrep -a qemu || echo "no qemu"

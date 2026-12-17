#!/bin/bash
set -eu
# Process name is truncated to 15 chars (qemu-system-x86). Never pkill -f:
# that matches wrapper scripts whose argv contains the string.
for pid in $(pgrep -x qemu-system-x86 2>/dev/null || true); do
  kill "$pid" 2>/dev/null || true
done
sleep 2
for p in 2312 2313 2322 2324 2222 2512 2521 2522 2523 2524 2525 2601 2602 2603 2604 2712 2713 2722 2724; do
  fuser -k "${p}/tcp" 2>/dev/null || true
done
sleep 1
ss -ltnp 2>/dev/null | grep -E '2312|2601|2712' || echo "ports free"
pgrep -a qemu || echo "no qemu"

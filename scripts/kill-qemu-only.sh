#!/bin/bash
for pid in $(pgrep -x qemu-system-x86 2>/dev/null || true); do
  kill "$pid" 2>/dev/null || true
done
sleep 2
pgrep -a qemu || echo no-qemu

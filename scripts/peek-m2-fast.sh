#!/bin/bash
pgrep -c qemu-system-x86_64 || echo 0
for d in debian-12 debian-13 ubuntu-22.04 ubuntu-24.04; do
  echo "==== $d ===="
  tail -n 10 "/mnt/d/server-guard/tmp-reports/m2-fast/${d}-run.txt" 2>/dev/null || echo no-run
  if [ -f "/mnt/d/server-guard/tmp-reports/m2-fast/${d}/timings.txt" ]; then
    cat "/mnt/d/server-guard/tmp-reports/m2-fast/${d}/timings.txt"
  fi
done

#!/bin/bash
for d in debian-12 debian-13 ubuntu-22.04 ubuntu-24.04; do
  echo "==== $d rc=$(cat /mnt/d/server-guard/tmp-reports/m2-fast/$d.rc 2>/dev/null || echo running) ===="
  tail -n 25 "/mnt/d/server-guard/tmp-reports/m2-fast/${d}-run.txt" 2>/dev/null || echo no-run
  echo "-- timings --"
  cat "/mnt/d/server-guard/tmp-reports/m2-fast/${d}/timings.txt" 2>/dev/null || true
  echo
done

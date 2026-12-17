#!/bin/bash
# Run guard-m2-vm.sh on all four distros serially. Fail fast.
set -euo pipefail
cd /mnt/d/server-guard
bin=${1:-/tmp/guard-m2}
outdir=${GUARD_M2_REPORT:-/tmp/guard-m2-report}
mkdir -p "$outdir" /mnt/d/server-guard/tmp-reports
sed -i 's/\r$//' test/guard-m2-vm.sh scripts/kill-qemu-only.sh
bash scripts/kill-qemu-only.sh || true
ok=0
fail=0
for d in debian-12 debian-13 ubuntu-22.04 ubuntu-24.04; do
  echo "######## M2 VM $d ########"
  if GUARD_M2_REPORT="$outdir" bash test/guard-m2-vm.sh "$bin" "$d" \
      2>&1 | tee "/mnt/d/server-guard/tmp-reports/m2-$d-run.txt"; then
    echo "OK $d"
    ok=$((ok+1))
  else
    echo "FAIL $d"
    fail=$((fail+1))
    bash scripts/kill-qemu-only.sh || true
  fi
  bash scripts/kill-qemu-only.sh || true
done
echo "M2 VM summary: ok=$ok fail=$fail"
[ "$fail" -eq 0 ]

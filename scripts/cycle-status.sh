#!/bin/bash
ls -la /tmp/vm-cycle-logs/ 2>/dev/null || echo "no logs"
pgrep -a qemu || echo "no qemu"
for f in /tmp/vm-cycle-logs/*.log; do
  [ -f "$f" ] || continue
  echo "== $(basename "$f") ($(wc -l <"$f") lines)"
  tail -n 3 "$f"
done

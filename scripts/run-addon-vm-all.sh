#!/bin/bash
# Run inside WSL Debian: the add-on VM case on the other supported images.
for d in "$@"; do
  echo "=== $d"
  bash /mnt/d/server-guard/scripts/run-addon-vm.sh "$d" 2>&1 | grep -E 'ADDON OK|ADDONFAIL|^OK \[|FAIL|Error|failed' | cut -c1-200 | head -12
done

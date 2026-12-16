#!/bin/bash
set -euo pipefail
sed -i 's/\r$//' /mnt/d/server-guard/scripts/free-qemu.sh \
  /mnt/d/server-guard/scripts/run-guard-vm.sh \
  /mnt/d/server-guard/test/guard-vm-check.sh \
  /mnt/d/server-guard/scripts/run-all-guard-vm.sh
bash /mnt/d/server-guard/scripts/free-qemu.sh
# Default: all four milestone-1 distros.
if [ "$#" -eq 0 ]; then
  set -- debian-12 debian-13 ubuntu-22.04 ubuntu-24.04
fi
exec bash /mnt/d/server-guard/scripts/run-guard-vm.sh "$@"

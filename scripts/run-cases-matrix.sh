#!/bin/bash
# Run inside WSL Debian: several VM cases on several images, one VM at a time.
# usage: run-cases-matrix.sh "case1 case2" distro1 distro2 ...
cases=$1; shift
for d in "$@"; do
  for c in $cases; do
    r=$(GUARD_ONLY=$c bash /mnt/d/server-guard/scripts/run-addon-vm.sh "$d" 2>&1 | grep -E ' OK$|^[A-Z]+ OK|FAIL' | tail -2 | tr '\n' ' ')
    echo "$d $c: ${r:-NO RESULT}"
  done
done
echo MATRIX DONE

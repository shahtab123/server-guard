#!/bin/bash
# Throwaway container: read-only look at CrowdSec's repository key (twice, to see it is stable).
docker run --rm rust:bookworm sh -c '
for i in 1 2; do
  curl -fsSL --proto =https --max-redirs 5 -o /tmp/k$i.asc https://packagecloud.io/crowdsec/crowdsec/gpgkey
  sha256sum /tmp/k$i.asc > /tmp/h$i; cat /tmp/h$i
done
wc -c /tmp/k1.asc
gpg --show-keys --with-colons /tmp/k1.asc 2>/dev/null | grep -E "^(pub|fpr)" | head
' > /mnt/d/server-guard/tmp-reports/crowdsec-probe.txt 2>&1

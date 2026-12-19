#!/bin/sh
# Sends one real test alert through ntfy.sh from a Debian/rust container and reads it back from the topic.
# Usage (inside a rust:1 container with the repo at /src): sh /src/scripts/prove-ntfy.sh
set -eu
cd /work 2>/dev/null || { mkdir -p /work && cd /work; tar -C /src --exclude=./target --exclude=./tmp-reports --exclude=./.guard-images --exclude=./.git -cf - . | tar -xf -; }
export CARGO_TARGET_DIR=/cache/target CARGO_HOME=/cache/cargo
cargo build -q -p guard 2>&1 | tail -2
G=/cache/target/debug/guard
topic="guard-proof-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
mkdir -p /etc/guard
printf 'purpose=\nchannel=ntfy\ntarget=https://ntfy.sh/%s\nchat=\nevents=login,port\n' "$topic" > /etc/guard/ui-settings
chmod 600 /etc/guard/ui-settings
echo "== guard alerts --test"
$G alerts --test; echo "exit=$?"
sleep 3
echo "== read back the topic"
curl -s --max-time 20 "https://ntfy.sh/$topic/json?poll=1" | head -c 600
echo

#!/bin/bash
# Run inside WSL Debian: test the guard crate and build a static musl binary
# in a rust:bookworm container (WSL has no cargo of its own).
set -euo pipefail
SRC=/tmp/sg-ui-src
rm -rf "$SRC"; mkdir -p "$SRC" /tmp/cargo-registry /tmp/cargo-git /tmp/cargo-target-ui /var/tmp/guard-bin
tar -C /mnt/d/server-guard --exclude=./target --exclude=./.git --exclude=./tmp-reports \
    --exclude=./.guard-images --exclude=./fuzz -cf - . | tar -C "$SRC" -xf -
find "$SRC" -name '*.rs' -o -name '*.toml' -o -name '*.css' -o -name '*.js' | xargs sed -i 's/\r$//' 2>/dev/null || true
docker run --rm --entrypoint bash \
  -v "$SRC":/src \
  -v /tmp/cargo-registry:/usr/local/cargo/registry \
  -v /tmp/cargo-git:/usr/local/cargo/git \
  -v /tmp/cargo-target-ui:/src/target \
  -w /src rust:bookworm -c '
set -e
rustup target add x86_64-unknown-linux-musl >/dev/null 2>&1
cargo test -p guard --lib -- --test-threads=1 2>&1 | tail -n 40
cargo build -p guard --release --target x86_64-unknown-linux-musl 2>&1 | tail -n 15
ls -la target/x86_64-unknown-linux-musl/release/guard
'
cp -f /tmp/cargo-target-ui/x86_64-unknown-linux-musl/release/guard /var/tmp/guard-bin/guard-ui
ls -la /var/tmp/guard-bin/guard-ui

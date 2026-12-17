#!/bin/bash
# Sync D:\server-guard to /tmp/sg-fix and run guard unit tests + release build.
set -euo pipefail
ROOT=/mnt/d/server-guard
SRC=/tmp/sg-m2
rm -rf "$SRC"
mkdir -p "$SRC"
cp -a "$ROOT"/. "$SRC"/
rm -rf "$SRC/target" "$SRC/.git"
sed -i 's/\r$//' "$ROOT/scripts/strip-text-cr.sh"
"$ROOT/scripts/strip-text-cr.sh" "$SRC"
docker run --rm \
  -v "$SRC":/src \
  -v /tmp/cargo-registry:/usr/local/cargo/registry \
  -v /tmp/cargo-git:/usr/local/cargo/git \
  -v /tmp/cargo-target-m2:/src/target \
  -w /src --entrypoint cargo rust:bookworm \
  test -p guard --features testing -- --test-threads=1
docker run --rm --entrypoint rustup \
  -v /tmp/cargo-registry:/usr/local/cargo/registry \
  -v /tmp/cargo-git:/usr/local/cargo/git \
  rust:bookworm target add x86_64-unknown-linux-musl || true
docker run --rm --entrypoint cargo \
  -v "$SRC":/src \
  -v /tmp/cargo-registry:/usr/local/cargo/registry \
  -v /tmp/cargo-git:/usr/local/cargo/git \
  -v /tmp/cargo-target-m2:/src/target \
  -w /src rust:bookworm \
  build -p guard --release --target x86_64-unknown-linux-musl --features testing
cp -f /tmp/cargo-target-m2/x86_64-unknown-linux-musl/release/guard /tmp/guard-m2
chmod +x /tmp/guard-m2
file /tmp/guard-m2
# Also keep a glibc debug build path for local tests
ls -la /tmp/guard-m2

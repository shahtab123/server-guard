#!/bin/bash
set -eu
# Build static musl binaries. rust:bookworm ENTRYPOINT is cargo; use rustup
# via --entrypoint for the target, then cargo for the build.
docker run --rm --entrypoint rustup \
  -v /tmp/cargo-registry:/usr/local/cargo/registry \
  -v /tmp/cargo-git:/usr/local/cargo/git \
  rust:bookworm target add x86_64-unknown-linux-musl

docker run --rm --entrypoint cargo \
  -v /tmp/sg-fix:/src \
  -v /tmp/cargo-registry:/usr/local/cargo/registry \
  -v /tmp/cargo-git:/usr/local/cargo/git \
  -v /tmp/cargo-target-fix:/src/target \
  -w /src \
  rust:bookworm \
  build -p guard --release --target x86_64-unknown-linux-musl

docker run --rm --entrypoint cargo \
  -v /tmp/sg-fix:/src \
  -v /tmp/cargo-registry:/usr/local/cargo/registry \
  -v /tmp/cargo-git:/usr/local/cargo/git \
  -v /tmp/cargo-target-fix:/src/target \
  -w /src \
  rust:bookworm \
  build -p vps-ready --release --target x86_64-unknown-linux-musl --features testing

docker run --rm --entrypoint file \
  -v /tmp/cargo-target-fix:/src/target \
  rust:bookworm \
  /src/target/x86_64-unknown-linux-musl/release/guard \
  /src/target/x86_64-unknown-linux-musl/release/vps-ready

ls -la /tmp/cargo-target-fix/x86_64-unknown-linux-musl/release/guard \
       /tmp/cargo-target-fix/x86_64-unknown-linux-musl/release/vps-ready

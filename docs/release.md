# Supply chain and release

Guard runs as root, so a release has to be checkable. This page says how a release is built and signed, and how to check it. **v0.9.0 is the first release built this way** (the pipeline ran on that tag and on v0.9.1). It was published before immutable releases were switched on, so it is not immutable; later releases are.

The engine under Guard is a fork of [vps-ready](https://github.com/bhimrazy/vps-ready) (see `NOTICE`). Guard has its own release pipeline and publishes nothing to crates.io: the `guard` crate has `publish = false`.

## Build

- **Toolchain:** release builds use an exact Rust version, `RUSTUP_TOOLCHAIN` in `release.yml`, because a different compiler produces different bytes. CI rebuilds with the same pin (`ci.yml` checks they match).
- **Targets:** `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`. musl links **statically**, so one binary runs on Debian and Ubuntu without caring about the host's libc. Both build on an x86_64 `ubuntu-24.04` runner, linked with `rust-lld` and the musl CRT bundled with the Rust target (see `.cargo/config.toml`).
- **Command:** `scripts/release-build.sh <target>` runs `cargo auditable build --release --locked --package guard --target <target>`. cargo-auditable (pinned and checksummed by `scripts/install-cargo-auditable.sh`) embeds the dependency list in the binary for vulnerability scanners. `--locked` fails the build if `Cargo.lock` would change. The script also checks that the binary is static, has the dependency list, and contains no build-machine path.
- **Release profile** (workspace `Cargo.toml`): `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = true`. A crash mid-change is handled like a power cut, by the on-disk journal and the lockout timer.
- **Reproducible builds.** CI (`release-build` job) builds each binary twice, from different paths and cargo homes, and fails if the hashes differ. Inputs: `--locked`, the pinned compiler, `SOURCE_DATE_EPOCH` set to the tag's commit time, `--remap-path-prefix` for build paths, and deterministic archives (`tar --sort=name --mtime --owner=0 --group=0 --numeric-owner`, `gzip -n`). That shows two builds match; it does not yet show that a published file rebuilds to the same bytes.

## Release pipeline

Hand-written in `.github/workflows/release.yml`, triggered by pushing a `v*` tag. The tag must equal the `guard` crate version.

1. **build** (one job per target): `release-build.sh`, then `package.sh`, which makes `guard-<version>-<target>.tar.gz`.
2. **sbom** (its own read-only job): `cargo cyclonedx` writes `guard-<version>.cdx.json` (CycloneDX 1.5) from `Cargo.lock`.
3. **release** (the `release` environment, `v*` tags only): writes `checksums.txt`, attests build provenance of the tarballs and SBOM, attests the SBOM against the tarballs, signs `checksums.txt` with cosign (keyless), and publishes the GitHub release. Assets go to a draft first, then it is published, so the release is complete before it becomes immutable. Tags such as `v0.9.0-rc.1` become pre-releases.

Only the last job has `contents: write`, `id-token: write` and `attestations: write`. Actions are pinned by SHA and the default permission is none.

## What each release ships

| File | Purpose |
|---|---|
| `guard-<ver>-<target>.tar.gz` | the static `guard` binary, `LICENSE-APACHE`, `LICENSE-MIT`, `NOTICE` (keeps the vps-ready credit) and `README.md`, one per target |
| `guard-<ver>.cdx.json` | SBOM, CycloneDX 1.5 |
| `checksums.txt` | SHA256 of the tarballs and the SBOM |
| `checksums.txt.sigstore.json` | cosign keyless signature bundle for `checksums.txt` |
| GitHub attestations | build provenance for each file, and the SBOM as a CycloneDX predicate of the tarballs |

There is no installer script, no `.deb`, no apt repository and no crates.io package. Install by downloading the tarball, verifying it ([SECURITY.md](../SECURITY.md#verifying-a-release)) and copying `guard` to `/usr/local/bin`.

## Before the first tag

In the repository settings: turn on immutable releases; create the `release` environment limited to `v*` tags; add tag rules so `v*` tags cannot be updated or deleted and only admins can create them. Then bump the version in the root `Cargo.toml` (the `[workspace.package]` version and the two `=` pins) and push the tag yourself. Nothing here pushes a tag.

## Repo hygiene

CI runs `cargo fmt --check`, `clippy -D warnings`, tests, docs, an MSRV check, musl builds, the double release build, and `cargo deny check` (`deny.toml`); plus CodeQL, OpenSSF Scorecard and weekly fuzzing. Guard never replaces itself or checks for updates on its own (`guard updatecheck` only tells you when you turn it on).

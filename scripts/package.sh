#!/usr/bin/env bash
# Packages a release build under dist/: one tarball with the guard binary,
# the licences, NOTICE (which keeps the vps-ready credit) and the README.
# Shared by the release workflow and the CI job that runs it without publishing.
#
# Usage: scripts/package.sh <target>
#
# Needs VERSION and SOURCE_DATE_EPOCH, and the binary from
# scripts/release-build.sh <target>.
set -euo pipefail

target=$1
: "${VERSION:?}" "${SOURCE_DATE_EPOCH:?}"
cd "$(dirname "$0")/.."

bin="target/$target/release/guard"
name="guard-$VERSION-$target"
rm -rf "dist/$name"
mkdir -p "dist/$name"
cp "$bin" LICENSE-APACHE LICENSE-MIT NOTICE README.md "dist/$name/"

# Deterministic order, owners and mtimes.
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
	-C dist -cf - "$name" | gzip -n >"dist/$name.tar.gz"

# The tarball must hold the binary and the credit file.
contents=$(tar -tzf "dist/$name.tar.gz")
for p in "$name/guard" "$name/NOTICE" "$name/LICENSE-APACHE" "$name/LICENSE-MIT"; do
	grep -qx "$p" <<<"$contents" || {
		echo "error: dist/$name.tar.gz lacks $p" >&2
		exit 1
	}
done
rm -rf "dist/$name"
ls -l "dist/$name.tar.gz"

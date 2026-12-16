#!/bin/sh
# Strip CR from text sources so Linux builds/tests match upstream LF.
# Skips known binary extensions. Listed helper; see docs/upstream-changes.md.
set -eu
root="${1:-.}"
find "$root" -type f \
  ! -path '*/target/*' \
  ! -path '*/.git/*' \
  ! -name '*.png' \
  ! -name '*.jpg' \
  ! -name '*.jpeg' \
  ! -name '*.webp' \
  ! -name '*.gif' \
  ! -name '*.ico' \
  ! -name '*.pdf' \
  ! -name '*.zip' \
  ! -name '*.gz' \
  ! -name '*.xz' \
  ! -name '*.o' \
  ! -name '*.a' \
  ! -name '*.so' \
  ! -name '*.dylib' \
  ! -name '*.exe' \
  ! -name '*.dll' \
  -print0 | xargs -0 sed -i 's/\r$//'

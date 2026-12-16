#!/bin/bash
set -eu
IMGDIR="${GUARD_IMAGE_DIR:-/tmp/guard-images}"
mkdir -p "$IMGDIR"
cd "$IMGDIR"

download() {
  name=$1
  url=$2
  algo=$3
  hash=$4
  if [ -f "$name.qcow2" ]; then
    echo "$name exists"
    echo "$hash  $name.qcow2" | "${algo}sum" -c
    return
  fi
  echo "GET $name"
  curl -fsSL --retry 3 -o "$name.qcow2.part" "$url"
  mv "$name.qcow2.part" "$name.qcow2"
  echo "$hash  $name.qcow2" | "${algo}sum" -c
}

download ubuntu-22.04 \
  "https://cloud-images.ubuntu.com/releases/jammy/release-20261020/ubuntu-22.04-server-cloudimg-amd64.img" \
  sha256 2099e63da0b822ef8e05e3d596c1b402eaaae658fc08ab919cb8495bfcdc488b

download ubuntu-24.04 \
  "https://cloud-images.ubuntu.com/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-amd64.img" \
  sha256 04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94

download debian-12 \
  "https://cloud.debian.org/images/cloud/bookworm/20261021-2638/debian-12-genericcloud-amd64-20261021-2638.qcow2" \
  sha512 9f181877006e8d9ca4f4554eba8729a829936f0f7d1db5e77f69b1ef0f6bc372b4d46f3dae39b10d84f9131496c2cc1d449264f26577fe934a79de5a5512a3dd

download debian-13 \
  "https://cloud.debian.org/images/cloud/trixie/20261021-2638/debian-13-genericcloud-amd64-20261021-2638.qcow2" \
  sha512 16e0965312c56feb331049d45d2b1b5778f3f942a33d4300eedbb97527707f2bea87c0006f3e4cc7a25fadbff739c4e235a51fb9bcd1b66fd554f7f8e80ba45c

ls -lh "$IMGDIR"

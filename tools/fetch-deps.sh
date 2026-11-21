#!/usr/bin/env sh
# Fetches pinned third-party sources into third_party/.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)

fetch() {
  name=$1 url=$2 tag=$3
  dest="$root/third_party/$name"
  if [ -f "$dest/CMakeLists.txt" ]; then
    echo "$name: present at $dest"
    return
  fi
  echo "$name: cloning $tag"
  git -c advice.detachedHead=false clone --depth 1 --branch "$tag" "$url" "$dest"
}

fetch aws-lc https://github.com/aws/aws-lc.git v1.73.0
fetch catch2 https://github.com/catchorg/Catch2.git v3.16.1

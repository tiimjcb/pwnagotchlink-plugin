#!/usr/bin/env bash
# Download pinned upstream binaries and verify their release checksums.
set -euo pipefail
name=$1
case "$name" in
  actionlint) version=1.7.12; repository=rhysd/actionlint ;;
  gitleaks) version=8.30.1; repository=gitleaks/gitleaks ;;
  *) exit 1 ;;
esac
case "$(uname -s)" in
  Linux) platform=linux ;;
  Darwin) platform=darwin ;;
  *) exit 1 ;;
esac
case "$(uname -m)" in
  x86_64) arch=x64; [[ "$name" != actionlint ]] || arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) exit 1 ;;
esac
archive="${name}_${version}_${platform}_${arch}.tar.gz"
checksums="${name}_${version}_checksums.txt"
temporary=$(mktemp -d)
trap 'rm -rf "$temporary"' EXIT
base="https://github.com/${repository}/releases/download/v${version}"
curl --fail --silent --show-error --location "$base/$archive" -o "$temporary/$archive"
curl --fail --silent --show-error --location "$base/$checksums" -o "$temporary/$checksums"
(cd "$temporary"; awk -v file="$archive" '$2 == file { print }' "$checksums" > selected.txt
 test -s selected.txt
 if command -v sha256sum >/dev/null; then sha256sum -c selected.txt; else shasum -a 256 -c selected.txt; fi)
mkdir -p "${RUNNER_TEMP:-/tmp}/pwnagotchlink-ci-bin"
tar -xzf "$temporary/$archive" -C "${RUNNER_TEMP:-/tmp}/pwnagotchlink-ci-bin" "$name"

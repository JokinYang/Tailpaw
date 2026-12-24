#!/usr/bin/env bash
# Builds Tailpaw's release binaries: without cgo, for Windows and
# Linux on amd64 and macOS on arm64 and amd64, with every tailscale.com feature Tailpaw does not use
# left out. The tags are the ones tailcat's own release builds use (its
# build-tags.txt), which is what keeps the binary at about a tenth of what
# an untagged build weighs.
#
# Usage: scripts/build.sh [version] [output directory]
#
# The version defaults to what git describes the checkout as. It is what
# `tailpaw version` and device.info report.
set -euo pipefail

version="${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
out="${2:-bin}"

cd "$(dirname "$0")/.."
tags="$(tr -d '\r\n' < "$(go list -m -f '{{.Dir}}' github.com/tailscale/tailcat)/build-tags.txt")"
if [ -z "$tags" ]; then
	echo "build: could not read tailcat's build tags" >&2
	exit 1
fi
mkdir -p "$out"

for target in windows/amd64 linux/amd64 darwin/arm64 darwin/amd64; do
	os="${target%/*}"
	arch="${target#*/}"
	name="$out/tailpaw-$os-$arch"
	[ "$os" = windows ] && name="$name.exe"
	# shellcheck disable=SC2086  # the tags are one comma-separated list
	CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -tags "$tags" -trimpath \
		-ldflags "-s -w -X main.version=$version" -o "$name" ./cmd/tailpaw
	printf '%s  %s bytes\n' "$name" "$(wc -c < "$name")"
done

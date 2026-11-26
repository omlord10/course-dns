#!/bin/sh
# Package the Linux service and its local demonstration stand.
set -eu
cd "$(dirname "$0")/.."
arch=${1:-amd64}
case "$arch" in amd64|arm64) ;; *) echo 'Choose amd64 or arm64' >&2; exit 2;; esac
out=${2:-"course-dns-linux-$arch.tar.gz"}
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
pkg="$tmp/course-dns"
mkdir -p "$pkg/dist" "$pkg/deploy"
GOTOOLCHAIN=local GOPROXY=off GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -mod=vendor -trimpath -o "$pkg/dist/course-dns" ./cmd/dnsserver
mkdir -p "$pkg/deploy/upstream" "$pkg/docs" "$pkg/tools"
cp demo.sh "$pkg/"
cp tools/cname_stand.py tools/local_stand.py "$pkg/tools/"
cp deploy/upstream/install.py deploy/upstream/README.md "$pkg/deploy/upstream/"
cp deploy/install.sh deploy/course-dns.service "$pkg/deploy/"
cp docs/Установка.md "$pkg/docs/"
license="$(go env GOROOT)/LICENSE"
if [ ! -f "$license" ]; then
    version=$(go env GOVERSION | sed -E 's/^go([0-9]+\.[0-9]+).*/\1/')
    license="/usr/share/doc/golang-$version-go/copyright"
fi
cp "$license" "$pkg/LICENSE.Go"
cp vendor/golang.org/x/net/LICENSE "$pkg/LICENSE.x-net"
cp vendor/golang.org/x/net/PATENTS "$pkg/PATENTS.x-net"
tar --owner=0 --group=0 --numeric-owner -czf "$tmp/archive.tar.gz" -C "$tmp" course-dns
mv -- "$tmp/archive.tar.gz" "$out"
printf '%s\n' "$out"

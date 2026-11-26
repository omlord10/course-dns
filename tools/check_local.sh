#!/bin/sh
# Build once, stage the package and exercise its binary in disposable Linux networks.
set -eu
cd "$(dirname "$0")/.."
export GOTOOLCHAIN=local GOPROXY=off PYTHONDONTWRITEBYTECODE=1
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
deploy/package.sh "$(go env GOARCH)" "$work/package.tar.gz"
tar -xzf "$work/package.tar.gz" -C "$work"
DESTDIR="$work/stage" UPSTREAM="127.0.0.1:8853" TLS_NAME="dot.course.test" "$work/course-dns/deploy/install.sh"
binary="$work/stage/usr/local/libexec/course-dns"

unshare --user --map-root-user --net sh -ec '
    ip link set lo up
    binary=$1
    "$2/demo.sh" --check
    go test -mod=vendor -race -count=1 ./...
    go vet -mod=vendor ./...
    python3 tools/local_stand.py --binary "$binary"
    python3 tools/cname_stand.py --binary "$binary"
    python3 tools/cname_stand.py --negative --binary "$binary"
    python3 tools/cname_stand.py --check-gui --binary "$binary"
    python3 tools/recovery_stand.py --binary "$binary"
    python3 tools/recovery_stand.py --silent --binary "$binary"
    python3 tools/recovery_stand.py --restart-resolver --binary "$binary"
    python3 deploy/upstream/smoke.py --binary "$binary"
    python3 deploy/upstream/smoke.py --ipv6 --binary "$binary"
    python3 tools/capacity_stand.py --binary "$binary" >/dev/null
    echo "PASS 256-entry eviction and zero TTL"
    python3 tools/timing_stand.py --binary "$binary" >/dev/null
    echo "PASS 192 verified DNS replies and process memory readings"
' sh "$binary" "$work/course-dns"

python3 tools/topology_stand.py --binary "$binary"
python3 tools/topology_stand.py --vpn-outage --binary "$binary"
echo "PASS local coursework checks"

#!/bin/sh
# Build locally and install into the current host or an offline staging tree.
set -eu
umask 022
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$src"
root=${DESTDIR:-}
if [ -n "$root" ]; then
    case "$root" in /*) ;; *) echo 'DESTDIR must be absolute' >&2; exit 2;; esac
    [ "$(realpath -m -- "$root")" != / ] || exit 2
else
    [ "$(id -u)" = 0 ] || { echo 'Run with sudo to install the system service' >&2; exit 1; }
    [ -d /run/systemd/system ] || { echo 'A running systemd is required' >&2; exit 1; }
fi
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
# Offline builds use the dependency snapshot distributed with this project.
if [ -f dist/course-dns ]; then
    cp dist/course-dns "$tmp/course-dns"
    chmod 0755 "$tmp/course-dns"
    "$tmp/course-dns" -version >/dev/null
else
    GOTOOLCHAIN=local GOPROXY=off go build -mod=vendor -trimpath -o "$tmp/course-dns" ./cmd/dnsserver
fi
config="$root/etc/course-dns"
bin="$root/usr/local/libexec/course-dns"
unit="$root/etc/systemd/system/course-dns.service"
install -d "$config" "$(dirname "$bin")" "$(dirname "$unit")"
if [ ! -e "$config/service.conf" ]; then
    # Check values before writing systemd's EnvironmentFile syntax.
    for value in "${LISTEN:-127.0.0.1:5300}" "${ALLOW:-127.0.0.0/8,::1/128}" "${UPSTREAM:-1.1.1.1:853}" "${TLS_NAME:-cloudflare-dns.com}"; do
        case "$value" in *[!a-zA-Z0-9.,:/_\[\]-]*) echo 'Invalid configuration character' >&2; exit 2;; esac
    done
    "$tmp/course-dns" -check -listen "${LISTEN:-127.0.0.1:5300}" -allow "${ALLOW:-127.0.0.0/8,::1/128}" \
        -upstream "${UPSTREAM:-1.1.1.1:853}" -tls-name "${TLS_NAME:-cloudflare-dns.com}" -ca "${CA_SOURCE:-}"
    ca=''
    if [ -n "${CA_SOURCE:-}" ]; then
        if grep -q 'PRIVATE KEY-----' "$CA_SOURCE"; then
            echo 'CA_SOURCE must contain only public certificates' >&2
            exit 2
        fi
        install -m 0644 "$CA_SOURCE" "$config/upstream-ca.pem"
        ca='/etc/course-dns/upstream-ca.pem'
    fi
    {
        printf 'LISTEN=%s\nALLOW=%s\n' "${LISTEN:-127.0.0.1:5300}" "${ALLOW:-127.0.0.0/8,::1/128}"
        printf 'UPSTREAM=%s\nTLS_NAME=%s\nCA_FILE=%s\n' "${UPSTREAM:-1.1.1.1:853}" "${TLS_NAME:-cloudflare-dns.com}" "$ca"
    } > "$tmp/service.conf"
    install -m 0644 "$tmp/service.conf" "$config/service.conf"
fi
# Atomic binary replacement also permits reinstall while the service is running.
stage=$(mktemp "$(dirname "$bin")/.course-dns.XXXXXX")
install -m 0755 "$tmp/course-dns" "$stage"
mv -f "$stage" "$bin"
install -m 0644 deploy/course-dns.service "$unit"
if [ -z "$root" ]; then
    systemctl daemon-reload
    systemctl enable course-dns.service
    systemctl restart course-dns.service
    systemctl is-active course-dns.service
fi

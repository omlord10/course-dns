#!/bin/sh
# Start the local teaching zone and forwarder using the packaged executable when present.
set -eu
cd "$(dirname "$0")"
usage() {
    echo "Использование: ./demo.sh [--gui | --tui | --check]"
    echo "Без параметров запускается графическая панель на 127.0.0.1."
}
[ "$#" -le 1 ] || { usage >&2; exit 2; }
case "${1:---gui}" in
    --gui|--tui) mode=${1:---gui} ;;
    --check) mode=--check-gui ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac
set -- "$mode"
if [ -f dist/course-dns ]; then
    set -- "$@" --binary dist/course-dns
fi
exec python3 -B tools/cname_stand.py "$@"

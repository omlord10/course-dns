#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
mkdir -p build/doxygen
go run docs/doxygen/pages.go > build/doxygen/pages.dox
doxygen Doxyfile

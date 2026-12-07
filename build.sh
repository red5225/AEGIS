#!/bin/sh
set -eu
cd "$(dirname "$0")"
command -v cc >/dev/null
command -v openssl >/dev/null
make clean all
if [ "${1:-}" = "--test" ]; then make test; fi

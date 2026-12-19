#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BIN=$(mktemp /tmp/airbotz-uceprotect-test.XXXXXX)
trap 'rm -f "$BIN"' EXIT HUP INT TERM

cd "$ROOT"
cc -Iinclude -D_POSIX_C_SOURCE=200809L -std=c11 -Wall -Wextra -Wpedantic \
    $(pkg-config --cflags libcurl) \
    -o "$BIN" tests/test_uceprotect_client.c src/uceprotect_client.c \
    src/abuseipdb_client.c src/provider_secrets.c src/path_security.c \
    $(pkg-config --libs libcurl)
"$BIN"

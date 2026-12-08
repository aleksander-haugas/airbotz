#!/bin/sh
# Explicit terminal-only entry point; the daemon remains an independent rc.d service.
AIRBOTZ_BIN="@PREFIX@/sbin/airbotz"

if [ "$#" -eq 0 ]; then
    echo "Usage: airbotz-cli [-c config] <command> [arguments]" >&2
    echo "Examples: airbotz-cli status | airbotz-cli audit --list" >&2
    exit 2
fi

if [ ! -x "$AIRBOTZ_BIN" ]; then
    echo "airbotz-cli: executable not found: $AIRBOTZ_BIN" >&2
    exit 1
fi

exec "$AIRBOTZ_BIN" "$@"

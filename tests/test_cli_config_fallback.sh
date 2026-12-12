#!/bin/sh
set -eu

repo_dir=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
airbotz="$repo_dir/airbotz"
invalid_config=$(mktemp /tmp/airbotz-invalid-config.XXXXXX)
trap 'rm -f "$invalid_config"' EXIT HUP INT TERM

printf 'unknown_option=1\n' > "$invalid_config"

set +e
output=$("$airbotz" -c "$invalid_config" audit cancel 2>&1)
result=$?
set -e

if [ "$result" -ne 1 ]; then
    echo "FAIL: audit cancel with invalid config returned $result, expected 1" >&2
    echo "$output" >&2
    exit 1
fi
case "$output" in
    *"Cannot read AirBotz configuration"*) ;;
    *)
        echo "FAIL: audit cancel did not stop at config validation" >&2
        echo "$output" >&2
        exit 1
        ;;
esac

echo "PASS: audit cancel is rejected when configuration is invalid"

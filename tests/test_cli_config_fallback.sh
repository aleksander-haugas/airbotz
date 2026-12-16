#!/bin/sh
set -eu

repo_dir=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
airbotz="$repo_dir/airbotz"
invalid_config=$(mktemp /tmp/airbotz-invalid-config.XXXXXX)
trap 'rm -f "$invalid_config"' EXIT HUP INT TERM

printf 'unknown_option=1\n' > "$invalid_config"

expect_rejected()
{
    description=$1
    shift
    set +e
    output=$("$airbotz" -c "$invalid_config" "$@" 2>&1)
    result=$?
    set -e

    if [ "$result" -ne 1 ]; then
        echo "FAIL: $description returned $result, expected 1" >&2
        echo "$output" >&2
        exit 1
    fi
    case "$output" in
        *"Cannot read AirBotz configuration"*) ;;
        *)
            echo "FAIL: $description did not stop at config validation" >&2
            echo "$output" >&2
            exit 1
            ;;
    esac
}

expect_rejected "audit start" audit
expect_rejected "audit category start" audit --category system
expect_rejected "audit check start" audit --check system.kernel
expect_rejected "audit cancel" audit cancel

echo "PASS: audit start, filtered starts and cancellation are rejected with invalid configuration"

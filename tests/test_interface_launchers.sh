#!/bin/sh
set -eu
repo_dir=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
sh -n "$repo_dir/tools/airbotz-cli.sh"
sh -n "$repo_dir/tools/airbotz-gui.sh"
sh -n "$repo_dir/tools/airbotz-notify.sh"
tmp=$(mktemp -d /tmp/airbotz-launchers.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
sed 's|@PREFIX@|/opt/airbotz|g' "$repo_dir/tools/airbotz-cli.sh" > "$tmp/airbotz-cli"
sed 's|@PREFIX@|/opt/airbotz|g' "$repo_dir/tools/airbotz-gui.sh" > "$tmp/airbotz-gui"
chmod 0555 "$tmp/airbotz-cli" "$tmp/airbotz-gui"
set +e
"$tmp/airbotz-cli" >/dev/null 2>&1
cli_rc=$?
set -e
[ "$cli_rc" -eq 2 ] || { echo "FAIL: CLI launcher without arguments returned $cli_rc" >&2; exit 1; }
set +e
"$tmp/airbotz-gui" --unknown >/dev/null 2>&1
gui_rc=$?
set -e
# GUI refuses root before argument parsing; a regular user receives usage status 2.
if [ "$gui_rc" -ne 1 ] && [ "$gui_rc" -ne 2 ]; then echo "FAIL: unexpected GUI launcher status $gui_rc" >&2; exit 1; fi
echo "PASS: independent CLI and KDE launcher syntax/usage validation"

#!/bin/sh
set -eu
repo_dir=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
sh -n "$repo_dir/tools/airbotz-cli.sh"
sh -n "$repo_dir/tools/airbotz-gui.sh"
sh -n "$repo_dir/tools/airbotz-notify-agent.sh"
sh -n "$repo_dir/tools/airbotz-notify.sh"
tmp=$(mktemp -d /tmp/airbotz-launchers.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
sed 's|@PREFIX@|/opt/airbotz|g' "$repo_dir/tools/airbotz-cli.sh" > "$tmp/airbotz-cli"
sed 's|@PREFIX@|/opt/airbotz|g' "$repo_dir/tools/airbotz-gui.sh" > "$tmp/airbotz-gui"
sed 's|@PREFIX@|/opt/airbotz|g' "$repo_dir/tools/airbotz-notify-agent.sh" > "$tmp/airbotz-notify-agent"
chmod 0555 "$tmp/airbotz-cli" "$tmp/airbotz-gui" "$tmp/airbotz-notify-agent"
set +e
"$tmp/airbotz-cli" >/dev/null 2>&1
cli_rc=$?
"$tmp/airbotz-gui" --unknown >/dev/null 2>&1
gui_rc=$?
"$tmp/airbotz-notify-agent" --unknown >/dev/null 2>&1
notify_rc=$?
set -e
[ "$cli_rc" -eq 2 ] || { echo "FAIL: CLI launcher without arguments returned $cli_rc" >&2; exit 1; }
[ "$gui_rc" -eq 1 ] || [ "$gui_rc" -eq 2 ] || { echo "FAIL: unexpected dashboard launcher status $gui_rc" >&2; exit 1; }
[ "$notify_rc" -eq 1 ] || [ "$notify_rc" -eq 2 ] || { echo "FAIL: unexpected notification launcher status $notify_rc" >&2; exit 1; }
echo "PASS: independent CLI, Qt dashboard and notification-agent launcher validation"

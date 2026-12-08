#!/bin/sh
#
# Verify make install packaging in a disposable DESTDIR. No live PREFIX or
# rc.d directory is touched.
#
set -eu

repo_dir=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
stage=$(mktemp -d /tmp/airbotz-install-test.XXXXXX) || exit 1

cleanup()
{
    rm -rf "$stage"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

prefix=/opt/airbotz
rcdir=/usr/local/etc/rc.d
binary="$stage$prefix/sbin/airbotz"
sample="$stage$prefix/etc/airbotz/airbotz.conf.sample"
rc_script="$stage$rcdir/airbotz"
cli_launcher="$stage$prefix/bin/airbotz-cli"
notify_launcher="$stage$prefix/bin/airbotz-notify-agent"
gui_launcher="$stage$prefix/bin/airbotz-gui"
notify_frontend="$stage$prefix/libexec/airbotz/airbotz-notify.sh"
persistent_dir="$stage/var/db/airbotz"
mkdir -p "$persistent_dir"
chmod 0700 "$persistent_dir"
printf '%s\n' '192.0.2.10' > "$persistent_dir/permanent.list"
chmod 0600 "$persistent_dir/permanent.list"

make -C "$repo_dir" DESTDIR="$stage" PREFIX="$prefix" RCDIR="$rcdir" install

for file in "$binary" "$sample" "$rc_script" "$cli_launcher" "$notify_launcher" "$notify_frontend"; do
    if [ ! -f "$file" ]; then
        echo "FAIL: staged install is missing $file" >&2
        exit 1
    fi
done

if [ -e "$gui_launcher" ]; then
    echo "FAIL: normal install unexpectedly installed the optional Qt dashboard" >&2
    exit 1
fi
if [ -e "$stage$prefix/etc/airbotz/airbotz.conf" ]; then
    echo "FAIL: install created a live configuration instead of a sample" >&2
    exit 1
fi
if [ ! -f "$persistent_dir/permanent.list" ] ||
   [ "$(cat "$persistent_dir/permanent.list")" != "192.0.2.10" ]; then
    echo "FAIL: install modified persistent IP state" >&2
    exit 1
fi
if [ -e "$stage$prefix/etc/rc.d/airbotz" ]; then
    echo "FAIL: rc.d script was incorrectly placed below PREFIX" >&2
    exit 1
fi

case "$(uname -s)" in
FreeBSD) mode() { stat -f '%Lp' "$1"; } ;;
*)       mode() { stat -c '%a' "$1"; } ;;
esac

check_mode()
{
    file=$1
    expected=$2
    actual=$(mode "$file")
    if [ "$actual" != "$expected" ]; then
        echo "FAIL: $file mode is $actual, expected $expected" >&2
        exit 1
    fi
}

check_mode "$binary" 555
check_mode "$sample" 640
check_mode "$rc_script" 555
check_mode "$cli_launcher" 555
check_mode "$notify_launcher" 555
check_mode "$notify_frontend" 555

grep -F 'airbotz_prefix="/opt/airbotz"' "$rc_script" >/dev/null
grep -F 'airbotz_enable:="NO"' "$rc_script" >/dev/null
grep -F 'airbotz_pidfile:="/var/run/airbotz.pid"' "$rc_script" >/dev/null
grep -F 'AIRBOTZ_BIN="/opt/airbotz/sbin/airbotz"' "$cli_launcher" >/dev/null
grep -F 'NOTIFY_FRONTEND="/opt/airbotz/libexec/airbotz/airbotz-notify.sh"' "$notify_launcher" >/dev/null

# A pre-existing live configuration is operator data and must survive uninstall.
live_config="$stage$prefix/etc/airbotz/airbotz.conf"
printf '%s\n' 'enable_pf=false' > "$live_config"

make -C "$repo_dir" DESTDIR="$stage" PREFIX="$prefix" RCDIR="$rcdir" uninstall

for file in "$binary" "$sample" "$rc_script" "$cli_launcher" "$notify_launcher" "$notify_frontend" "$gui_launcher"; do
    if [ -e "$file" ]; then
        echo "FAIL: uninstall left managed file $file" >&2
        exit 1
    fi
done
if [ ! -f "$live_config" ] ||
   [ "$(cat "$live_config")" != "enable_pf=false" ]; then
    echo "FAIL: uninstall removed or modified live configuration" >&2
    exit 1
fi
if [ ! -f "$persistent_dir/permanent.list" ] ||
   [ "$(cat "$persistent_dir/permanent.list")" != "192.0.2.10" ]; then
    echo "FAIL: uninstall removed or modified persistent IP state" >&2
    exit 1
fi

echo "PASS: staged install/uninstall removes managed files and preserves live config and persistent IP state"

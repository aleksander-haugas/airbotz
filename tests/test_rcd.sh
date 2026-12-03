#!/bin/sh
#
# Exercise the installed rc.d wrapper against the host rc.subr and daemon(8),
# but keep the executable, config, PID file and all processes in a disposable
# directory. This test never invokes the system-installed AirBotz service.
#
set -eu

if [ "$(uname -s)" != "FreeBSD" ]; then
    echo "SKIP: rc.d lifecycle integration requires FreeBSD rc.subr and daemon(8)"
    exit 0
fi

repo_dir=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
base=$(mktemp -d /tmp/airbotz-rcd-test.XXXXXX) || exit 1
prefix="$base/prefix"
rcdir="$base/rc.d"
binary="$prefix/sbin/airbotz"
config="$base/airbotz.conf"
pidfile="$base/airbotz.pid"
rcconf="$base/rc.conf"
rcconf_bad="$base/rc-bad.conf"
rcconf_bad_pid="$base/rc-bad-pid.conf"
rc_script="$rcdir/airbotz"
child_pid=""
stale_pid=""

cleanup()
{
    if [ -f "$pidfile" ]; then
        pid=$(cat "$pidfile" 2>/dev/null || true)
        case "$pid" in
        ""|*[!0-9]*) ;;
        *)
            # Never signal the deliberately stale PID fixture.
            if [ "$pid" != "$stale_pid" ]; then
                kill -TERM "$pid" 2>/dev/null || true
            fi
            ;;
        esac
    fi
    if [ -n "$child_pid" ]; then
        kill -TERM "$child_pid" 2>/dev/null || true
    fi
    rm -rf "$base"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

mkdir -p "$prefix/sbin" "$rcdir"
# rc.subr validates the executable identity from the PID file. A shell
# script would run as /bin/sh and therefore cannot stand in for the native
# AirBotz binary when procname is checked.
cat > "$base/fake_airbotz.c" <<'EOF'
#include <signal.h>
#include <unistd.h>

static volatile sig_atomic_t stopping;

static void
request_stop(int signo)
{
    (void)signo;
    stopping = 1;
}

int
main(void)
{
    if (signal(SIGTERM, request_stop) == SIG_ERR ||
        signal(SIGINT, request_stop) == SIG_ERR)
        return 1;

    while (!stopping)
        pause();

    return 0;
}
EOF
${CC:-cc} -O2 -Wall -Wextra -o "$binary" "$base/fake_airbotz.c"
chmod 0555 "$binary"
: > "$config"

# Generate the same PREFIX-substituted script that make install produces.
sed -e "s|@PREFIX@|$prefix|g" \
    -e 's|load_rc_config "$name"|. "$AIRBOTZ_TEST_RC_CONF"|' \
    "$repo_dir/rc.d/airbotz" > "$rc_script"
chmod 0555 "$rc_script"

write_rcconf()
{
    file=$1
    cfg=$2
    pid_path=${3:-$pidfile}
    printf 'airbotz_enable="YES"\nairbotz_config="%s"\nairbotz_pidfile="%s"\n' \
        "$cfg" "$pid_path" > "$file"
}

run_rc()
{
    action=$1
    file=$2
    env AIRBOTZ_TEST_RC_CONF="$file" /bin/sh "$rc_script" "$action"
}

wait_for_pidfile()
{
    attempt=0
    while [ "$attempt" -lt 50 ]; do
        if [ -s "$pidfile" ]; then
            pid=$(cat "$pidfile" 2>/dev/null || true)
            case "$pid" in
            ""|*[!0-9]*) ;;
            *)
                if kill -0 "$pid" 2>/dev/null; then
                    child_pid=$pid
                    return 0
                fi
                ;;
            esac
        fi
        sleep 0.1
        attempt=$((attempt + 1))
    done
    return 1
}

wait_for_exit()
{
    pid=$1
    attempt=0
    while [ "$attempt" -lt 50 ]; do
        if ! kill -0 "$pid" 2>/dev/null; then
            child_pid=""
            return 0
        fi
        sleep 0.1
        attempt=$((attempt + 1))
    done
    return 1
}

write_rcconf "$rcconf" "$config"

# Use a recently exited, valid PID rather than an out-of-range sentinel.
sleep 0.1 &
stale_pid=$!
wait "$stale_pid"
printf '%s\n' "$stale_pid" > "$pidfile"

if run_rc start "$rcconf"; then
    :
else
    echo "FAIL: rc.d start did not recover from a stale disposable PID file" >&2
    exit 1
fi

if ! wait_for_pidfile; then
    echo "FAIL: daemon(8) did not create a live child PID file" >&2
    exit 1
fi
started_pid=$child_pid

if ! run_rc status "$rcconf"; then
    echo "FAIL: rc.subr status did not recognize the isolated child" >&2
    exit 1
fi

if ! run_rc stop "$rcconf"; then
    echo "FAIL: rc.subr stop did not stop the isolated child" >&2
    exit 1
fi
if ! wait_for_exit "$started_pid"; then
    echo "FAIL: isolated child remained alive after rc.subr stop" >&2
    exit 1
fi

# The executable and every parent directory must be root-controlled and
# free of symlink traversal before daemon(8) launches it as root.
bad_prefix="$base/prefix-link"
bad_binary_script="$rcdir/airbotz-bad-binary"
ln -s "$prefix" "$bad_prefix"
sed -e "s|@PREFIX@|$bad_prefix|g" \\
    -e 's|load_rc_config "$name"|. "$AIRBOTZ_TEST_RC_CONF"|' \\
    "$repo_dir/rc.d/airbotz" > "$bad_binary_script"
chmod 0555 "$bad_binary_script"
saved_rc_script=$rc_script
rc_script=$bad_binary_script
write_rcconf "$rcconf_bad" "$config"
if run_rc start "$rcconf_bad" >/dev/null 2>&1; then
    echo "FAIL: rc.d accepted a symlinked executable parent" >&2
    exit 1
fi
rc_script=$saved_rc_script

chmod 0777 "$binary"
if run_rc start "$rcconf_bad" >/dev/null 2>&1; then
    chmod 0555 "$binary"
    echo "FAIL: rc.d accepted a group/other-writable executable" >&2
    exit 1
fi
chmod 0555 "$binary"

# A shared sticky directory is not safe as the final PID directory:
# daemon(8)'s pidfile(3) open follows a pre-existing final-component symlink.
unsafe_pidfile="/tmp/${base##*/}.pid"
if [ -e "$unsafe_pidfile" ]; then
    echo "FAIL: disposable unsafe PID fixture already exists: $unsafe_pidfile" >&2
    exit 1
fi
write_rcconf "$rcconf_bad_pid" "$config" "$unsafe_pidfile"
if run_rc start "$rcconf_bad_pid" >/dev/null 2>&1; then
    echo "FAIL: rc.d accepted a PID file directly beneath /tmp" >&2
    exit 1
fi
if [ -e "$unsafe_pidfile" ]; then
    echo "FAIL: rejected PID path created a file in /tmp" >&2
    exit 1
fi

# A pre-existing final-component symlink is rejected.
mkdir "$base/private-pid-dir"
ln -s "$config" "$base/private-pid-dir/airbotz.pid"
write_rcconf "$rcconf_bad_pid" "$config" "$base/private-pid-dir/airbotz.pid"
if run_rc start "$rcconf_bad_pid" >/dev/null 2>&1; then
    echo "FAIL: rc.d accepted a symlinked PID file" >&2
    exit 1
fi

# Parent symlinks are rejected rather than passed to daemon(8).
ln -s "$base/private-pid-dir" "$base/pid-dir-link"
write_rcconf "$rcconf_bad_pid" "$config" "$base/pid-dir-link/airbotz.pid"
if run_rc start "$rcconf_bad_pid" >/dev/null 2>&1; then
    echo "FAIL: rc.d accepted a symlinked PID parent" >&2
    exit 1
fi

# The pre-start guard must reject a path containing shell-significant spaces.
bad_config="$base/bad config.conf"
: > "$bad_config"
write_rcconf "$rcconf_bad" "$bad_config"
if run_rc start "$rcconf_bad" >/dev/null 2>&1; then
    echo "FAIL: rc.d accepted a configuration path containing whitespace" >&2
    exit 1
fi
if [ -e "$pidfile" ]; then
    echo "FAIL: rejected rc.d start left a PID file" >&2
    exit 1
fi

echo "PASS: isolated rc.d stale-PID recovery, start/status/stop and path validation"

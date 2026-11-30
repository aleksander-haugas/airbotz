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
cat > "$binary" <<'EOF'
#!/bin/sh
trap 'exit 0' INT TERM
while :; do
    sleep 1
done
EOF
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
    printf 'airbotz_enable="YES"\nairbotz_config="%s"\nairbotz_pidfile="%s"\n' \
        "$cfg" "$pidfile" > "$file"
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

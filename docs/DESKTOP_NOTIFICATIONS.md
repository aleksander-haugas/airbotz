# Desktop Notifications

Status: frontend prototype only. The KDE Plasma notification presentation has
been verified manually with `notify-send`; the repository frontend validates
and renders a bounded event record, but it is not yet connected to the daemon.

## Frontend

`tools/airbotz-notify.sh` runs as the logged-in desktop user and accepts one
record per line:

```text
SCAN_ALERT|rule|severity|source|destination|port|protocol|interface
```

Only `medium` and `high` heuristic severities are accepted. Rule and interface
tokens, address character sets, port range, protocol and record length are
validated before calling the fixed `/usr/local/bin/notify-send` executable.
The notification explicitly says that the finding is heuristic and that the
action is observation only. The frontend has no root requirement and no PF,
socket-administration or host-configuration operations.

Run a local presentation test from the KDE session:

```sh
sh tools/airbotz-notify.sh --test
```

Validate input handling without displaying a notification:

```sh
make test-notify-frontend
```

A synthetic record can be rendered in dry-run mode:

```sh
printf '%s\\n' 'SCAN_ALERT|tcp_syn_vertical_scan|medium|10.26.48.19|10.26.48.64|2222|tcp|wlan0' | \
    sh tools/airbotz-notify.sh --stdin --dry-run
```

## Security boundary and remaining work

The input format is an internal frontend contract, not a transport. Do not pipe
the root-only AirBotz log into this program or relax its permissions: that log
may contain authentication metadata. Do not expose the existing administrative
IPC socket to desktop users.

The next integration stage must add a separate, read-only event channel with
strict peer identity/permissions, bounded buffering, disconnect handling and
rate limiting. The daemon should publish only validated `SCAN_ALERT` metadata,
not arbitrary log lines. The desktop agent must remain unprivileged. No
notification may change PF state or trigger automatic network blocking.

No daemon integration, autostart entry, installation rule or runtime service
change is included in this prototype.

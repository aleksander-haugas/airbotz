# Desktop Notifications

Status: KDE frontend and private FIFO listener prototype. The frontend has been
verified manually with `notify-send`; the FIFO listener is deliberately not
yet connected to the daemon.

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

## Private FIFO listener

Start the listener from the user's KDE terminal:

```sh
sh tools/airbotz-notify.sh --listen
```

It creates `$XDG_RUNTIME_DIR/airbotz-notify.fifo` as a user-owned FIFO with
mode `0600`. It verifies that the runtime directory belongs to the current
user and has mode `0700`. The process remains in the foreground and displays
only validated notification records. Stop it with Ctrl-C; its exit handler
removes the FIFO only if it is still a FIFO owned by the current user.

The daemon publisher is not implemented yet. The next stage will verify the
FIFO identity again from the root process, open it with nonblocking/no-follow
semantics, and drop events if no listener is present. It must never block packet
capture.

## Security boundary

Do not pipe the root-only AirBotz log into this program or relax its
permissions: that log may contain authentication metadata. Do not expose the
existing administrative IPC socket to desktop users. The FIFO is a one-way
notification channel, not a command interface. No notification may change PF
state or trigger automatic network blocking.

No daemon integration, autostart entry, installation rule or runtime service
change is included in this stage.

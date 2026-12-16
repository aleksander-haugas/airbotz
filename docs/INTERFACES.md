# AirBotz Interfaces

AirBotz has four independent runtime components:

1. **Core daemon** (`airbotz`): SSH monitoring, optional passive packet observation, local inventory, audit work, persistence and configured PF response.
2. **Terminal CLI** (`airbotz-cli`): terminal entry point for status queries and explicit administrative workflows.
3. **Notification agent** (`airbotz-notify-agent`): unprivileged KDE session process that listens on the validated private FIFO and presents best-effort scan notifications.
4. **Qt 6 dashboard** (`airbotz-gui`): optional unprivileged graphical client for read-only inspection.

## Independent operation

- The daemon continues when the CLI exits, the dashboard closes or the notification agent stops.
- Run `airbotz-cli status` without launching a desktop session.
- Run `airbotz-notify-agent` to listen for desktop notifications; `airbotz-notify-agent --test` tests notification presentation.
- Build the optional dashboard with `make gui`, install it separately with `make install-gui`, and launch it as the logged-in desktop user with `airbotz-gui`.
- The normal `make install` does not require Qt 6 and does not install the dashboard.

## Security boundary

The administrative Unix socket remains root-only (mode 0600) and retains its peer-credential checks. The Qt dashboard does not connect to that socket, invoke sudo/doas, or reuse administrative CLI commands.

The dashboard uses a separate optional read-only Unix socket. Set `readonly_socket_uid` to the numeric UID of the desktop account to enable it; the default is zero (disabled). The daemon creates `/var/run/airbotz-readonly-UID.sock` in root-controlled `/var/run`, assigns the configured UID as owner, sets mode 0600 and checks peer credentials after accepting each connection.

The read-only interface exposes bounded, allow-listed queries for status, LAN inventory/history, local socket and service snapshots, active PF rule snapshots, saved audit/vulnerability reports and saved integrity results. It does not expose administrative operations. The dashboard cannot start audits, refresh vulnerability feeds, scan the filesystem, modify PF, block addresses, control services or rewrite configuration.

The complete current GUI navigation, page behavior, request contracts, refresh behavior, failure handling and demonstration-only modules are documented in **[GUI_QT6.md](GUI_QT6.md)**. That is the canonical GUI reference; this document intentionally keeps only the cross-interface architecture and security boundary.

The notification path is independent and one-way. The daemon writes validated records to a private per-user FIFO; it does not start desktop processes or accept commands from the session.

## Installation layout

- `PREFIX/sbin/airbotz`: daemon and CLI command implementation.
- `BINDIR/airbotz-cli`: terminal-only entry point.
- `LIBEXECDIR/airbotz-notify.sh`: notification frontend.
- `BINDIR/airbotz-notify-agent`: unprivileged notification listener launcher.
- `LIBEXECDIR/airbotz-dashboard`: optional Qt 6 dashboard binary.
- `BINDIR/airbotz-gui`: optional unprivileged dashboard launcher.

Uninstall removes only managed program files and launchers; it does not alter live configuration, daemon state, PF rules or the running service.

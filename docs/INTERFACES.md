# AirBotz Interfaces

AirBotz has four independent runtime components:

1. **Core daemon** (airbotz): packet observation, SSH monitoring, audit jobs,
   persistence and configured PF response. It does not require either interface
   to be open.
2. **Terminal CLI** (airbotz-cli): explicit terminal/admin entry point.
3. **Notification agent** (airbotz-notify-agent): unprivileged KDE session
   process that listens on the validated private FIFO and displays scan alerts.
4. **Qt 6 dashboard** (airbotz-gui): optional unprivileged graphical client.
   It is a separate process and is not required by the daemon or CLI.

## Independent operation

- Run airbotz-cli status without launching KDE.
- Run airbotz-notify-agent to listen for desktop notifications.
- Run airbotz-notify-agent --test to test notification presentation.
- Build the optional dashboard with make gui, then install it separately
  with make install-gui.
- Run airbotz-gui from the logged-in desktop user.
- The daemon continues when the CLI exits, the dashboard closes or the
  notification agent is stopped.

## Security boundary

The existing administrative Unix socket remains root-only and retains its
peer-credential checks. The Qt dashboard does not connect to that socket,
invoke sudo/doas, or reuse administrative CLI commands.

The dashboard uses a dedicated optional read-only Unix socket, separate from
the root-only administrative socket. Set `readonly_socket_uid` to the numeric
UID of the desktop account to enable it. The daemon creates
`/var/run/airbotz-readonly-UID.sock`, owned by that UID with mode 0600, and
checks peer credentials after accepting each connection. The endpoint accepts only bounded read-only queries: `STATUS`, `LAN_PAGE <offset>`, `LAN_DEVICE <mac> <offset>`, `AUDIT_PAGE <offset> [limit]`, `VULN_PAGE <type> <offset> [limit]`, `INTEGRITY_SUMMARY` and `INTEGRITY_RESULT`. Responses use explicit schema markers; the current LAN_PAGE response is schema 4. STATUS exposes an allow-listed runtime summary; LAN_PAGE aggregates persisted ARP history by MAC; LAN_DEVICE returns paginated history for one MAC; AUDIT_PAGE, VULN_PAGE and the integrity requests expose only already-produced local reports and manifests. They do not start an audit, refresh vulnerability databases, scan the filesystem or perform administrative actions. The network summary includes the first configured capture interface's current IPv4 subnet and, when available, SSID/BSSID. The BSSID describes the observer interface's current access point, not the AP used by each remote device. This context is refreshed periodically. The default UID is zero (disabled).

The dashboard does not connect to the administrative socket, invoke sudo/doas,
modify PF, block addresses, start/stop services or rewrite configuration.
Privileged audit execution and administrative operations remain unavailable
through the dashboard socket.

The notification agent remains independent. Closing the dashboard does not
stop notification delivery, and disabling Qt does not affect the daemon,
terminal CLI or notification agent.

## Installation layout

- PREFIX/sbin/airbotz: daemon and CLI command implementation.
- BINDIR/airbotz-cli: terminal-only entry point.
- LIBEXECDIR/airbotz-notify.sh: notification frontend.
- BINDIR/airbotz-notify-agent: unprivileged notification listener launcher.
- LIBEXECDIR/airbotz-dashboard: optional Qt 6 dashboard binary.
- BINDIR/airbotz-gui: optional unprivileged dashboard launcher.

The normal make install does not require Qt 6 and installs no dashboard.
make install-gui installs the optional GUI. Uninstall removes only managed
program files and launchers; it does not alter live configuration, daemon
state, PF rules or the running service.

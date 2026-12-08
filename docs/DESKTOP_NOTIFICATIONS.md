# Desktop notification channel

AirBotz provides a one-way, best-effort notification path from the privileged
monitoring daemon to an unprivileged KDE Plasma session. The daemon never
starts a desktop process, never sends commands to the session, and never waits
for a GUI reader.

## Security and delivery model

The daemon accepts only bounded printable `SCAN_ALERT|` records with exactly
eight fields. Severity, address characters, protocol, interface token and
numeric port are validated. The publisher requires the FIFO's parent directory
to be owned by the configured desktop UID with mode 0700, and the FIFO to be
owned by that UID with mode 0600. It uses nonblocking, no-follow opens and
checks that the opened FIFO is the same inode that was inspected.

An unavailable listener, missing FIFO, permission mismatch or full FIFO
causes the notification to be dropped rather than delaying packet processing.
Exact duplicate records are suppressed for 30 seconds in a bounded in-memory
cache. The publisher has no read path and cannot receive commands.

The desktop agent runs as the logged-in user, not root. The root daemon writes
only to the explicitly configured FIFO. The FIFO is created inside that
user's private runtime directory and is removed when the listener exits.

## Enablement procedure

Notifications are disabled by default. They require all three features:
passive network capture, scan detection and desktop notifications. They do not
enable packet capture or scan detection implicitly.

1. In the KDE session, run these commands as the normal desktop user:

   ```sh
   printf 'UID=%s\\n' "$(id -u)"
   printf 'XDG_RUNTIME_DIR=%s\\n' "$XDG_RUNTIME_DIR"
   test -n "$XDG_RUNTIME_DIR" && test -d "$XDG_RUNTIME_DIR"
   stat -f 'owner=%u mode=%Lp type=%HT' "$XDG_RUNTIME_DIR"
   ```

   Record the numeric UID and exact runtime directory. The directory must be
   owned by that UID and have mode 0700. Do not assume the path or UID; do not
   copy values from another account or another login session.

2. Start the user agent in a terminal in that KDE session:

   ```sh
   airbotz-notify-agent
   ```

   This notification-agent launcher is installed by `make install`. For a source-tree-only test,
   use `airbotz-notify-agent`. Do not run either command with
   `sudo`. Keep it running; it creates
   `$XDG_RUNTIME_DIR/airbotz-notify.fifo`.

3. Before changing the daemon configuration, confirm that the FIFO exists
   and has the expected ownership and mode:

   ```sh
   stat -f 'owner=%u mode=%Lp type=%HT' "$XDG_RUNTIME_DIR/airbotz-notify.fifo"
   ```

   Expected: owner equals the desktop UID, mode is 600, type is FIFO.

4. In the root-owned AirBotz configuration, set the three notification
   options using the values obtained above. Also ensure that the two existing
   prerequisites are enabled and correctly configured:

   ```ini
   network_capture_enabled=true
   network_interfaces=wlan0
   network_capture_buffer_bytes=1048576
   network_scan_detection_enabled=true
   desktop_notifications_enabled=true
   notification_fifo_path=/var/run/xdg/USERNAME/airbotz-notify.fifo
   notification_uid=1001
   ```

   Replace the example interface, runtime path and UID with the actual values.
   The sample above is illustrative, not a ready-made configuration. The FIFO
   basename must remain exactly `airbotz-notify.fifo`.

5. Validate the configuration and the daemon build before any deployment or
   restart. A configuration change takes effect only after the daemon loads
   it. Do not restart a production daemon until the operator has reviewed the
   full active configuration and explicitly approved that change.

The user's runtime directory may be created anew on login. If its path changes,
the configured FIFO path must be updated before enabling notifications. DHCP
address changes do not require configuration changes: source and destination
addresses are taken from each observed packet.

## Operational behavior

If the FIFO is absent, its permissions are unexpected, or the desktop session
is closed, notifications are dropped and packet detection continues normally.
Port 0 means the detector did not provide one destination port (for example,
a multi-port IPv6 UDP campaign).

Notifications are informational only. The channel never changes PF policy,
blocks traffic, or treats LAN membership, RFC1918 addresses or known MAC
addresses as proof of trust. It does not notify for every packet; it forwards
scan findings at the points where the detection engine records them.

The notification agent is separate from the optional Qt 6 dashboard (airbotz-gui).
The CLI, dashboard and notification agent can each be used independently.

## Tests

- `make test-notify-publisher`: validates bounded records, FIFO ownership and
  mode checks, nonblocking delivery, duplicate suppression, and the no-reader
  case (a failed delivery must not suppress a later successful delivery).
- `make test-notify-integration`: exercises the daemon-side publisher and
  frontend parser over a disposable FIFO. The frontend runs in dry-run mode;
  this validates rendered text without invoking DBus or contacting the live
  daemon.
- `make test-config`: validates configuration defaults and enablement
  prerequisites.

The core lifecycle test also feeds two synthetic Ethernet/IPv4/TCP SYN frames
directly into the production packet callback in memory. It verifies that the
real packet parser and scan detector cross the configured threshold and write
the expected event to a disposable FIFO. The frames are never transmitted on
any network interface.

For a controlled KDE popup test, first start the frontend as the normal desktop
user in one terminal:

```sh
sh tools/airbotz-notify.sh --listen
```

Then, in a second terminal in the same desktop session, run:

```sh
make tests/test_core_lifecycle
./tests/test_core_lifecycle --notify-live "$XDG_RUNTIME_DIR/airbotz-notify.fifo"
```

The test-only hook uses the current user's UID and a synthetic TCP SYN scan
inside the process. It traverses the production packet callback, detector and
notification publisher, then sends one event to the live user FIFO. It does
not start the AirBotz daemon, open BPF, transmit packets, invoke PF, alter the
active configuration, install files or restart services. Run both commands
without `sudo`. Stop the listener with Ctrl+C afterward.

The ordinary `make test` core lifecycle test exercises the same detector path
against a disposable FIFO and checks the exact event record.

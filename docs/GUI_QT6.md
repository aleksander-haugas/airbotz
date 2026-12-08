# AirBotz Qt 6 desktop dashboard

The dashboard is a separate, unprivileged Qt 6 Widgets application. It is optional and is not part of the daemon or CLI build.

## Build

On FreeBSD, install the Qt 6 development package using the system's normal package workflow, then verify that pkg-config --modversion Qt6Widgets and pkg-config --modversion Qt6Network succeed.

    make gui

The target uses pkg-config and the C++ compiler. The default make and make test targets do not require Qt 6.

## Install separately

    make install-gui

This installs the dashboard under $(PREFIX)/libexec/airbotz/airbotz-dashboard and the unprivileged launcher as $(BINDIR)/airbotz-gui.

Run it from the logged-in desktop user:

    airbotz-gui

Do not run the dashboard as root.

## Current implementation boundary

The dashboard connects to a dedicated optional read-only Unix socket. Enable it by setting `readonly_socket_uid=1001` (replace 1001 with the desktop account's actual `id -u`) in the active root-owned configuration. The daemon creates `/var/run/airbotz-readonly-UID.sock` with owner UID and mode 0600. It verifies peer credentials and accepts only the single `STATUS` request. The response is a small allow-listed projection of daemon counters.

The administrative socket remains root-only and is never used by the dashboard. The GUI has no commands for PF changes, address blocking, audit execution, service control or configuration writes. The overview, SSH alerts view and network view display only allow-listed aggregate status fields (SSH authentication and detection counters, detector visibility degradation, capture state, packet count, scan findings, IPv6 UDP scan campaign counters, kernel drops, truncated packets, read errors, active in-memory ARP neighbor count and persistent ARP device inventory count). The client requires the exact `schema=1` marker for STATUS and `schema=2` for LAN_PAGE. The network view displays the first configured capture interface's IPv4 address/subnet and, when available, its current associated SSID/BSSID. This BSSID belongs to the observer interface; it is not attributed to remote ARP peers. The daemon refreshes this context periodically so roaming can update the displayed association. The LAN inventory aggregates the complete persisted IPv4 ARP history by MAC, without filtering older rows by the observer's current subnet or interface. Each MAC group displays its most recently observed IP, the number of stored IP records, summed observations, first and last observation times, and a derived ONLINE/OFFLINE state. ONLINE means observed within the previous five minutes; OFFLINE means no observation in that interval. This is an observation-based estimate, not a live connectivity probe. The underlying per-interface/per-IP history remains persisted and unchanged; the dashboard only aggregates it for presentation. These are current daemon counters, not an event timeline; the GUI does not expose usernames or source addresses. Detailed alert history and audit/integrity pages remain placeholders until their own read-only query contracts are designed and tested.

The notification listener remains an independent process and is launched with airbotz-notify-agent. The GUI can therefore be closed or omitted without stopping the daemon, CLI or notification agent.

# AirBotz — Qt 6 graphical interface

## 1. Purpose and status

The AirBotz dashboard is an optional Qt 6 Widgets desktop client. It runs as the logged-in desktop user and reads information exposed by the daemon through a dedicated, UID-restricted Unix-domain socket. An optional advanced panel in the existing IP Reputation page can administer feed approvals through a second, separately authenticated, narrowly scoped socket when explicitly enabled by the root-owned configuration.

The GUI does not replace the CLI and is not required for the daemon, SSH monitoring, packet capture, persistence or notification agent to operate. Its advanced feed controls do not provide general system administration.

This document is the canonical reference for the current graphical interface. It describes the implementation in `src/gui/airbotz_ui.cpp`, the GUI-specific activity helpers in `src/gui/service_activity.h` and `src/gui/jail_activity.h`, the read-only IPC handler in `src/core.c`, and the build/install targets in the Makefile.

**Project status:** active development. A visible menu entry does not imply that its underlying security engine is complete. In particular, Antivirus is demonstration-only and the Dependencies tab is currently a placeholder.

## 2. Build, installation and launch

The dashboard executable is optional and is excluded from the normal daemon/CLI build. The `make test` target does include the two GUI activity-helper tests (`test-jail-activity` and `test-service-activity`), which require Qt 6 Core; they do not build or exercise the full dashboard.

Check that Qt 6 Widgets and Network development metadata is available:

```sh
pkg-config --modversion Qt6Widgets
pkg-config --modversion Qt6Network
```

Build:

```sh
make gui
```

Install separately:

```sh
make install-gui
```

The optional installation places the dashboard binary at:

- `$(PREFIX)/libexec/airbotz/airbotz-dashboard`
- `$(BINDIR)/airbotz-gui` — unprivileged launcher

Launch from the logged-in desktop session:

```sh
airbotz-gui
```

Do not run the dashboard as root. The launcher rejects UID 0 and starts the installed dashboard directly. The standard `make install` does not install the Qt dashboard; `make install-gui` is a separate step. The default `make` does not require Qt 6. The ordinary `make test` requires Qt 6 Core for its activity-helper tests; `make gui` additionally requires Qt 6 Widgets and Network.

## 3. Main window and navigation

The current window has a left navigation rail, a workspace header, a daemon/IPC connection indicator and a stacked page area. The initial window size is 1440 × 900, with a minimum size of 1100 × 720.

The navigation currently contains eight entries:

| Section | Current purpose | Implementation status |
|---|---|---|
| Resumen | Consolidated local status and attention indicators | Implemented, read-only |
| Red | LAN/ARP inventory, per-device history and local sockets | Implemented, read-only |
| Auditoría | Saved host-audit results and control details | Implemented, reads saved reports |
| Vulnerabilidades | Saved package/CVE correlation with KEV and EPSS context | Implemented, reads saved reports |
| Integridad | Existing baseline and last saved verification report | Implemented, reads saved results |
| Firewall | PF state, managed-address counts and active rules/counters | Implemented, read-only |
| Servicios | Service inventory, resource snapshot and observed activity | Implemented, read-only; dependency view is a placeholder |
| Antivirus | Illustrative antivirus dashboard | Demo only; no scanning or protection engine |

The Resumen page provides quick navigation to Red, Auditoría, Vulnerabilidades and Integridad. The header's daemon indicator reflects the local IPC connection; it is not a separate health certification of every AirBotz subsystem.

There is no standalone SSH navigation page in the current implementation. SSH information appears in Resumen through daemon-provided counters and source/detection state. The dashboard does not display SSH usernames or source addresses.

## 4. Summary page

The Resumen page combines counters and status from several read-only requests.

### Headline metrics

- Devices observed in the persisted LAN inventory.
- Packets observed by passive capture.
- Audit controls requiring review, calculated from WARN, FAIL and ERROR results.
- Unique affected CVEs in the local vulnerability correlation.

### Detail panels

- Network traffic: packet and byte totals, IPv4/IPv6, TCP/UDP, kernel receive/drop counters, read errors and malformed capture records.
- Audit: total controls and PASS/WARN/FAIL/ERROR/INFO counts.
- Vulnerabilities: affected CVEs/packages, CISA KEV and elevated/moderate EPSS priorities.
- Protection: SSH authentication failures and behavioural findings, SSH source availability/partial visibility, PF state and temporary/permanent managed-address counts and drift indicators.
- Integrity: baseline object counts, policy/roots and last verification result.
- Capture: capture state, active/configured interfaces, kernel drops and statistics errors.

The attention area reports available findings and incomplete/degraded sources. An empty findings list is not presented as proof of a clean system when reports, baseline verification or data sources are missing.

The page includes an explicit **Actualizar** action. It refreshes the displayed summary; it does not initiate a host audit, vulnerability-feed refresh, filesystem scan or configuration change.

## 5. Network page

The Red page has two tabs: **ARP** and **Conexiones**.

### 5.1 ARP and LAN inventory

The ARP view displays:

- Current observer-network context: configured capture interface, IPv4 address/subnet and, when available, associated Wi-Fi SSID/BSSID.
- Default gateway state and address.
- Accumulated observed packet count.
- ONLINE and OFFLINE device counts.
- Number of persisted IP records.
- Retained network findings, kernel packet drops and capture read errors.

The device inventory groups persisted IPv4 ARP history by MAC address. The table shows MAC, derived state, classification, most recently observed IP, distinct IP count, reappearances and last observation. The history dialog exposes per-interface/per-IP records, including first/last observation, observation count, SSID, network/prefix, source and reappearance count. Both lists are paginated.

The observer's SSID/BSSID describes the local capture interface's current association. It is not an attribution of a remote ARP peer to that access point.

**ONLINE** means the MAC was observed during the preceding five minutes. **OFFLINE** means there has been no observation in that interval. This is a time-based observation estimate, not a ping, reachability test or proof that a device is disconnected.

The persisted history is aggregated for display; opening the page does not rewrite the inventory. Older IP records are not discarded merely because the observer has moved to another subnet or interface.

### 5.2 Local connections

The Conexiones tab displays a bounded snapshot of local sockets obtained by the daemon. Columns include user, process, PID, protocol, local endpoint, remote endpoint and a presentation-level state.

The GUI shows at most 25 rows from this response. TCP/UDP state labels are derived from the returned socket endpoints; they are not a packet-level connection tracker. This view does not terminate connections, change firewall policy or expose a remote host's process information.

### 5.3 Network refresh and visibility limits

The GUI refreshes network context on a five-second timer. The daemon's actual capture coverage still depends on configured interfaces, BPF availability, switch/VLAN visibility and capture health. A working GUI connection does not prove that all LAN traffic is visible.

AirBotz observes traffic delivered to configured interfaces. The dashboard does not perform active network scans or probes.

## 6. Audit page

The Auditoría page reads the last persisted audit report through paginated read-only IPC.

The results table presents the control identifier, area, result and severity. The page provides summary counts and a selected-control detail area for the title, status, summary, evidence, recommendation and metadata. Search/filter controls and page navigation operate on the retrieved report; the reload action rereads available saved results.

Opening or refreshing this page does **not** execute the audit engine. If there is no completed report, the page must indicate that the report is unavailable or incomplete rather than substituting example results.

Audit statuses are distinct from severity. WARN is a review result and is not automatically proof of an exploitable vulnerability. Refer to the audit-engine and operator documentation for the meaning of individual controls.

## 7. Vulnerabilities page

The Vulnerabilidades page reads the locally saved package/vulnerability correlation. It does not update advisory feeds or contact external services.

### Summary

The page displays unique affected packages, unique CVEs, CISA KEV count and EPSS elevated/moderate priority counts. It also reports catalog availability and the number of CVE/package relationships.

### Findings table and filters

The table shows CVE, package, KEV membership, EPSS score and priority. The current filters include:

- All retrieved findings.
- Entries listed in CISA KEV.
- Known-exploited or elevated/moderate priority findings.
- Lower-priority findings.

Text search covers the retrieved finding fields. Results are paginated in groups of 25 in the GUI; the client retrieves the saved source data in bounded batches of up to 50 records.

Selecting a row displays package/version, origin, VuXML identifier, affected range, KEV/EPSS information, EPSS percentile/date and the available topic/description.

KEV membership indicates that a CVE is listed as known exploited at a global level; it does not prove exploitation of this host. EPSS is a probability estimate, not evidence of compromise. A VuXML match indicates that the installed package version falls within an affected range.

If no local correlation is available, the page instructs the operator to generate the inventory and correlation through the CLI. The GUI reload action only rereads the local result.

## 8. Integrity page

The Integridad page reads the configured baseline summary and the last saved verification report.

The summary includes protected object totals and counts for files, directories, symbolic links and other object types, plus baseline policy and roots. The result table presents saved changes with type, path and result; the page also displays the saved verification summary.

This page does not create or replace a baseline, start a filesystem scan, sign a manifest or modify protected files. Those operations remain explicit CLI/offline workflows. A missing baseline or missing verification report must not be interpreted as a successful integrity check.

## 9. Firewall page

The Firewall page displays:

- PF runtime state as reported by the daemon.
- Counts of managed temporary and permanent addresses.
- A paginated view of active PF rules from the loaded kernel ruleset.
- Rule number, action, direction, address family, packet/byte counters and displayed rule text.

The rules table displays up to 25 rules per page. The GUI refreshes this page on a 15-second timer while the dashboard is open.

This is an observational view. It does not load/reload a ruleset, add or remove addresses, alter tables, block a host, or change PF configuration. A PF state of enabled does not prove that a particular traffic flow is blocked. For ownership, rule ordering, table consistency and recovery procedures, use the unified PF operator guide.

## 10. Services page

The Servicios page contains four tabs: **Resumen**, **Inventario**, **Actividad** and **Dependencias**.

### 10.1 Summary

The summary reports the number of detected rc.d service scripts, running services, stopped services and services enabled for automatic startup. It also separates:

- Running, stopped and unknown states.
- Enabled, disabled and manual startup configuration.
- The five highest observed service CPU consumers and their reported RSS memory.

Resource values are based on the primary PID and snapshot data returned for that service. They do not represent the sum of all child processes or a continuous performance profile.

### 10.2 Inventory

The inventory table contains service name, observed state, startup configuration, origin, PID and description. Search covers service name, PID and displayed description. Filters can narrow the list by state, startup setting and origin; **Limpiar** resets those filters.

A service may be shown as unknown when its state cannot be established safely. Unknown must not be collapsed into stopped. In particular, scripts with custom status hooks are not blindly invoked when doing so could execute non-status actions. An installed or enabled rc.d script is not proof that the service is healthy or running.

The query is observational. The GUI does not start, stop, enable, disable, reload or reconfigure a service.

### 10.3 Activity

The activity view contains a current service snapshot and a locally retained event history. It records observed transitions such as service start, stop and restart (including PID changes while a service remains running). Jail lifecycle observations are also incorporated into the shared activity history.

The history is stored in the desktop user's Qt settings and is capped at 500 events. It begins when the GUI's periodic observation starts; it does not reconstruct events from before observation began. If the GUI is not running, it cannot observe transitions during that interval.

### 10.4 Dependencies

The Dependencies tab currently displays a placeholder. Verified rc.d dependency relationships have not yet been loaded. The page explicitly avoids inferring dependencies from similar service names. REQUIRE, BEFORE and KEYWORD metadata extraction is future work for this view.

### 10.5 Refresh

The service page performs an initial read when selected and refreshes every 30 seconds while it remains the active page. Leaving the page stops its refresh timer. These requests are read-only snapshots and do not alter rc.conf or runtime service state.

## 11. Antivirus page — demonstration only

The Antivirus navigation entry currently calls a generic demo-page builder. Its banner labels the page as **DEMO · DATOS FICTICIOS** and explicitly states that its sample engine, protection state, scan time, detections, file names and quarantine results are fabricated examples.

There is currently no antivirus engine behind this page. It does not scan files, detect malware, quarantine objects, delete files, or provide real-time protection. The demonstration must not be used as evidence that the host is protected.

## 12. GUI read-only IPC and security model

### 12.1 Separate socket

The dashboard uses a dedicated optional Unix-domain socket:

`/var/run/airbotz-readonly-UID.sock`

The active root-owned AirBotz configuration enables it with `readonly_socket_uid` set to the numeric UID of the desktop account. The default value is zero (disabled). Replace the example UID with the actual desktop user's `id -u`; do not copy a sample number without checking it.

When enabled, the daemon creates the socket in root-controlled `/var/run`, assigns the configured desktop UID as owner, sets mode 0600 and checks peer credentials for each accepted connection. The endpoint is distinct from the feed-administration socket and from the root-only control socket.

The dashboard launcher rejects root execution. It does not invoke sudo/doas or connect to the root-only control socket.

### 12.2 Current read-only request surface

The current GUI uses these request families:

| Request | Purpose |
|---|---|
| `STATUS` | Allow-listed daemon, SSH, PF, gateway and capture counters/context |
| `CONNECTIONS_PAGE` | Bounded local socket snapshot |
| `SERVICES_PAGE` | Service and jail inventory/resource snapshot |
| `PF_RULES_PAGE <offset>` | Paginated active PF rule snapshot |
| `LAN_PAGE <offset>` | MAC-grouped persisted LAN inventory |
| `LAN_DEVICE <mac> <offset>` | Per-MAC persisted observation history |
| `AUDIT_PAGE <offset> [limit]` | Saved audit report page |
| `VULN_PAGE summary <offset>` | Saved vulnerability correlation summary |
| `VULN_PAGE findings <offset> <limit>` | Saved CVE/package findings |
| `INTEGRITY_SUMMARY` | Existing integrity baseline metadata |
| `INTEGRITY_RESULT` | Last saved integrity verification report |

The GUI expects explicit response schema markers. Current versions include schema 1 for STATUS, connections, services, PF rules, LAN_DEVICE, audit, vulnerability and integrity responses, and schema 4 for LAN_PAGE. These are implementation contracts; clients must reject malformed, oversized or inconsistent responses rather than render partial data as authoritative.

The daemon rejects commands outside the read-only handler's allow-listed request surface. Feed approval operations are never sent through this read-only endpoint.

### 12.3 Separate advanced feed-administration socket

The optional advanced panel in **Red y Firewall → Reputación IP** uses:

`/var/run/airbotz-feed-admin-UID.sock`

Enable it only in the root-owned daemon configuration with
`feed_admin_uid` set to the numeric UID of the intended desktop account. The
default is zero (disabled). This setting is independent of
`readonly_socket_uid`; both sockets perform peer-credential checks and are
owned by the configured UID with mode 0600. Enabling or changing the setting
requires an intentional daemon restart. Do not copy a sample UID: obtain the
account's actual value with `id -u`.

The closed request surface is limited to `FEED_ADMIN_STATUS`, `FEED_REVIEW`,
`FEED_TRANSITION` and `FEED_REFRESH_NOW`. Review records start with no
permissions. The only transitions exposed are download approval, reputation
approval, withdrawal, and suspension. Re-review is allowed only from SUSPENDED
and creates a fresh review record with permissions cleared. Each accepted
policy mutation is audited and persisted through the approval store; policy
recovery is then reloaded.

The Reputation IP feed table allows selecting one source and pressing
**Actualizar ahora** beside the read-only **Actualizar** button. This explicit
administrator request bypasses the normal refresh interval and previous
terminal cycle result for that source only, but still requires a current,
valid download approval. It runs the same bounded HTTPS download, validation,
snapshot persistence and durable cycle-state recording as automatic refresh.
The result is audited and returned to the GUI. It does not grant approval,
activate unapproved sources, change PF or refresh other feeds. The GUI cannot
select arbitrary commands or edit daemon configuration.

### 12.4 Operations deliberately unavailable to the GUI

The dashboard cannot:

- Start or execute a host audit.
- Refresh/download vulnerability feeds or run package-manager audit updates.
- Start a filesystem integrity scan, create/update a baseline or sign a manifest.
- Change PF rules, PF tables or managed addresses.
- Block or unblock IP addresses.
- Start, stop, restart, enable, disable or reload services.
- Edit AirBotz, SSH, PF, Samba or other system configuration (including `feed_admin_uid`).
- Enable a service after an audit or hardening result.
- Initiate active network scans or probes.
- Run an antivirus scan or quarantine/delete files.

A page refresh means rereading data available from the daemon or saved local reports. It does not mean running the underlying operation.

## 13. Failure and stale-data handling

The GUI uses bounded IPC requests and response-size limits. A missing socket, timeout, malformed schema, oversized response or inconsistent record count is reported as unavailable/invalid data; it must not be replaced with plausible-looking sample values.

Interpret the page states carefully:

- **No connection:** the dashboard cannot reach its read-only daemon endpoint.
- **Unavailable:** the corresponding report or data source could not be read.
- **No report/baseline:** no saved result is available; this is not a PASS.
- **Unknown service state:** the service state could not be established safely.
- **Degraded/partial capture or SSH source:** visibility is incomplete.
- **Demo:** the content is fictional and not a real security result.

The dashboard is not an event-streaming SIEM. Most pages display snapshots, counters, persisted inventories or the last saved reports.

## 14. Independent components

Closing the dashboard does not stop the daemon, CLI or notification agent. The notification listener remains an independent process launched through `airbotz-notify-agent`. Qt is optional and can be omitted from systems that use only the daemon and terminal CLI.

Related documentation:

- `docs/GUI_REORGANIZATION_PLAN.md` — current navigation inventory, destination map and step-by-step UI roadmap.
- `docs/INTERFACES.md` — concise overview of process/interface separation and IPC boundaries.
- `docs/COMMANDS.md` — CLI commands and explicit administrative workflows.
- `docs/TESTING.md` — complete test catalog and validation requirements.
- `docs/AUDIT_ENGINE_DESIGN.md` — audit engine contract and controls.
- `docs/SERVICE_DISCOVERY.md` — service discovery/inventory behavior.
- `docs/SSH_SECURITY_GUIDE.md` — SSH assessment and operator procedures.
- `docs/PF_OPERATOR_CONTRACT.md` — unified PF security, integration and recovery guide.
- `docs/NETWORK_CAPTURE.md` — passive capture and network parser boundaries.

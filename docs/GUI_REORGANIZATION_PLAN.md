# AirBotz — UI reorganization and implementation roadmap

## 1. Purpose

This document is the working inventory and checklist for reorganizing the AirBotz Qt 6 graphical interface. The objective is to reduce the number of top-level navigation entries, group related capabilities into tabs, preserve existing behavior, and add new areas incrementally.

This is a navigation and UI work plan. It does not authorize changes to daemon behavior, system configuration, services, PF, SSH, files, or other runtime state.

## 2. Baseline: current navigation

The current implementation in `src/gui/airbotz_ui.cpp` creates eight top-level navigation entries in this order:

| # | Current entry | Current page/content | Current implementation status |
|---:|---|---|---|
| 1 | Resumen | Dashboard metrics, attention items, daemon/IPC and subsystem status, quick links | Implemented; read-only |
| 2 | Red | Two tabs: ARP/LAN inventory and local connections | Implemented; read-only |
| 3 | Auditoría | Saved audit report, filters, pagination and selected-control details | Implemented; reads saved report |
| 4 | Vulnerabilidades | Saved package/CVE correlation, KEV/EPSS context, filters and details | Implemented; reads saved report |
| 5 | Integridad | Baseline summary and last saved verification report | Implemented; read-only |
| 6 | Firewall | PF state, managed-address counts and paginated active rules/counters | Implemented; read-only |
| 7 | Servicios | Four tabs: Resumen, Inventario, Actividad and Dependencias | Implemented read-only; Dependencias is a placeholder |
| 8 | Antivirus | Generic demonstration page with fabricated engine, scan, detection and quarantine data | Demo only; no real antivirus engine |

### 2.1 Current tab inventory

- **Red**
  - ARP: observer context, gateway, observed devices and retained LAN history.
  - Conexiones: bounded local socket snapshot.
- **Servicios**
  - Resumen: service counts, state/startup distribution and resource snapshot.
  - Inventario: rc.d service inventory, state, startup configuration, origin and search/filters.
  - Actividad: observed service and jail transitions, with locally retained history.
  - Dependencias: placeholder; verified rc.d dependency relationships are not implemented.
- **Other current pages**
  - Resumen, Auditoría, Vulnerabilidades, Integridad, Firewall and Antivirus currently have no internal navigation tabs.

### 2.2 Existing implementation boundaries

- The GUI is an optional Qt 6 client using a dedicated UID-restricted, read-only IPC socket.
- The GUI currently reads saved audit, vulnerability and integrity results; refreshing a page does not run those engines.
- Red, Firewall and Servicios display read-only snapshots and do not perform administrative actions.
- Antivirus is explicitly marked as demo data. It does not scan, detect, quarantine or delete files.
- There is no central system-log viewer in the current navigation.
- A proposed destination or tab in this roadmap is not evidence that the feature already exists.

## 3. Target navigation

The proposed target is six top-level sections:

| Order | Target section | Responsibility |
|---:|---|---|
| 1 | Inicio | Consolidated status, attention items and shortcuts |
| 2 | Red y Firewall | LAN visibility, local connections and PF observation |
| 3 | Seguridad | Host audit, vulnerabilities and filesystem integrity |
| 4 | Protección | Antivirus capabilities, browser checks, downloads, applications, threat analysis and controlled cleanup |
| 5 | Servicios | Service inventory, activity, resources and dependencies |
| 6 | Registros | Central read-only viewer for system, boot, security, network and application logs |

The target is a grouping proposal. Existing features must be moved without losing their current behavior or data contracts.

## 4. Destination map: current item to target location

| Current location/item | Target location | Target tab/view | Work |
|---|---|---|---|
| Resumen | Inicio | Resumen | Rename/reposition; preserve metrics and quick links |
| Red / ARP | Red y Firewall | LAN / ARP | Move existing view |
| Red / Conexiones | Red y Firewall | Conexiones | Move existing view |
| Firewall | Red y Firewall | PF / Firewall | Move existing PF view |
| Auditoría | Seguridad | Auditoría | Move existing report view |
| Vulnerabilidades | Seguridad | Vulnerabilidades | Move existing report view |
| Integridad | Seguridad | Integridad | Move existing baseline/result view |
| Antivirus demo | Protección | Estado / overview | Replace demo presentation only when real data exists; never present sample values as real |
| New browser inventory | Protección | Navegador | New feature; not implemented |
| New malware/file scan | Protección | Análisis / Amenazas | New feature; requires a real, identified scanning engine |
| New download inspection | Protección | Descargas | New feature; define safe inspection and reputation sources |
| New application review | Protección | Aplicaciones | New feature; package inventory and security assessment |
| New quarantine | Protección | Cuarentena | New feature; requires safe isolation, recovery and authorization design |
| New cleanup | Protección | Limpieza | New feature; preview and explicit confirmation required |
| Servicios / Resumen | Servicios | Resumen | Keep |
| Servicios / Inventario | Servicios | Inventario | Keep |
| Servicios / Actividad | Servicios | Actividad | Keep |
| Servicios / Dependencias | Servicios | Dependencias | Keep placeholder clearly identified until implemented |
| New log discovery/viewer | Registros | Todos los registros and category views | New feature; not implemented |

## 5. Proposed tab structure

### 5.1 Inicio

- Resumen general.
- Alertas y elementos para revisar.
- Estado de los módulos and source availability.
- Accesos rápidos to Red y Firewall, Seguridad, Protección, Servicios and Registros.

### 5.2 Red y Firewall

- Resumen.
- Interfaces.
- LAN / ARP.
- Conexiones.
- PF / Firewall.

The Interfaces view discovers the host's interfaces locally through FreeBSD system APIs. It is read-only and does not depend on the daemon's `INTERFACES_PAGE` IPC response. The inventory includes interface identity/type, state, MAC, IP addresses and MTU where available. Interface names and types must be discovered dynamically; do not hardcode Linux device names or assume a fixed set of FreeBSD drivers.

### 5.3 Seguridad

- Auditoría.
- Vulnerabilidades.
- Integridad.

Do not create a second audit-history interface until its data source and purpose are defined. Existing saved reports and audit history documentation are not automatically a GUI history feature.

### 5.4 Protección

Suggested tabs, to be implemented incrementally:

- Estado: protection summary and source/engine availability.
- Análisis: scan options supported by a real engine.
- Amenazas: confirmed detections and clearly separated heuristic findings.
- Navegador: browser/profile inventory, extension state, versions, permissions and official extension links.
- Descargas: downloaded-file inspection and hash/reputation information.
- Aplicaciones: installed application/package review.
- Cuarentena: isolated items, details and controlled restoration.
- Limpieza: preview and user-approved cleanup of supported caches/temporary files.
- Historial: actual completed scans and actions only.
- Configuración: engine/source status, policy and exclusions.

Do not add fictitious scan results, protection states, detection counts or quarantine entries. Do not treat optional utilities such as download managers as mandatory security extensions. Do not automatically install extensions or modify browser profiles.

### 5.5 Servicios

Keep the existing four tabs:

- Resumen.
- Inventario.
- Actividad.
- Dependencias.

The dependency tab remains explicitly incomplete until verified dependency relationships are available. Do not invoke custom rc.d status hooks if they can cause side effects. Do not start, stop, enable, disable or restart services as part of UI reorganization.

### 5.6 Registros

Proposed views:

- Todos los registros.
- Arranque y apagado.
- Kernel y sistema.
- Seguridad y autenticación.
- Red y Firewall.
- Servicios.
- Aplicaciones.

Required viewer capabilities, subject to implementation and security review:

- Discover available log sources; do not assume every conventional path exists.
- Read original log content without modifying it.
- Search text and filter by time, source and severity when those fields can be parsed reliably.
- Paginate large files and bound memory/IPC responses.
- Handle rotated and compressed logs where supported.
- Clearly distinguish unavailable, unreadable, empty, unsupported and partially parsed sources.
- Optionally follow new entries with bounded polling.
- Export selected results without altering source logs.

Potential sources include files under `/var/log`, rotated files, boot messages such as `/var/run/dmesg.boot` when present, and the current kernel message buffer. Actual sources depend on FreeBSD configuration, syslog routing, services and permissions. Binary accounting/session databases must not be treated as ordinary text logs.

The viewer must use a strict allow-list or a safe discovered-source registry, enforce path and symlink protections, limit file size and read ranges, and remain read-only. It must not expose arbitrary root file reads, log deletion, truncation or editing.

## 6. Work checklist and acceptance gates

Use these checkboxes as the single source of progress. A task is complete only after its code change is reviewed, the relevant build/tests pass, and the behavior is checked in the GUI. Documentation-only completion must not be confused with implementation completion.

### Phase 0 — Baseline and safeguards

- [x] Record the eight current top-level navigation entries from the implementation.
- [x] Record existing Red tabs.
- [x] Record existing Servicios tabs and the Dependencies placeholder.
- [x] Record Antivirus as demo-only.
- [x] Define the six-section target navigation.
- [x] Capture a baseline build/test result before changing GUI code.
- [x] Record equivalent UI review notes: user confirmed all six sections are present and Servicios retains its four tabs.
- [x] Identify page constructors, navigation indices, refresh timers and IPC requests affected by each move.

### Phase 1 — Navigation skeleton

- [x] Add the six target top-level entries: Inicio, Red y Firewall, Seguridad, Protección, Servicios and Registros.
- [x] Introduce the internal tab containers: Red/Firewall and Auditoría/Vulnerabilidades/Integridad; preserve the existing ARP/Conexiones and Servicios tabs.
- [x] Preserve existing styling and page implementations; no IPC command or backend behavior was changed.
- [x] Update navigation labels, initial/page titles, selected-state handling and dashboard quick links.
- [x] Update page indices and refresh-timer conditions for the new section layout.
- [x] Build the GUI and verify every top-level entry and nested tab manually.
- [x] Organize Red y Firewall into Resumen, Interfaces, LAN / ARP, Conexiones and Firewall tabs.
- [x] Add a read-only, dynamically discovered FreeBSD interface inventory and its GUI table.
- [x] Apply light tab-bar backgrounds and selected/unselected tab styling in Red y Firewall and Seguridad.
- [x] Add visible, color-tinted icons to Red y Firewall, Seguridad and Servicios tabs; user confirmed the icons are clearly visible.

### Phase 2 — Functional verification of moved views, one at a time

- [ ] Verify Inicio summary and quick links after all navigation indices change.
- [ ] Verify Red y Firewall / Resumen metrics and refresh behavior.
- [x] Verify Interfaces inventory against the host's actual interfaces and available addresses; user confirmed the displayed information is correct.
- [ ] Verify LAN / ARP data, pagination and device history.
- [ ] Verify local socket display and limits in Conexiones.
- [ ] Verify PF state, rules, counters, pagination and refresh behavior in Firewall.
- [ ] Verify Seguridad / Auditoría saved report, filters, pagination and detail panel.
- [ ] Verify Seguridad / Vulnerabilidades saved correlation, KEV/EPSS fields, filters and details.
- [ ] Verify Seguridad / Integridad baseline and saved verification report states.
- [ ] Verify the existing Antivirus demo is clearly labelled and does not imply real protection.
- [ ] Verify Servicios remains unchanged with all four tabs and their data.
- [ ] Verify Registros is clearly identified as a planned capability until its implementation exists.

### Phase 2 — Move existing pages, one at a time (historical checklist)

- [ ] Move Red / ARP into Red y Firewall / LAN.
- [ ] Verify LAN data, pagination and device history.
- [ ] Move Red / Conexiones into Red y Firewall / Conexiones.
- [ ] Verify local socket display and limits.
- [ ] Move Firewall into Red y Firewall / PF.
- [ ] Verify PF state, rules, counters, pagination and refresh behavior.
- [ ] Move Auditoría into Seguridad / Auditoría.
- [ ] Verify saved report, filters, pagination and detail panel.
- [ ] Move Vulnerabilidades into Seguridad / Vulnerabilidades.
- [ ] Verify saved correlation, KEV/EPSS fields, filters and details.
- [ ] Move Integridad into Seguridad / Integridad.
- [ ] Verify baseline and saved verification report states.
- [ ] Move the existing Antivirus demo page into Protección / Estado as a clearly labelled demo or empty capability state.
- [ ] Verify Servicios remains unchanged with all four tabs.
- [ ] Verify Inicio summary and quick links after all navigation indices change.

### Phase 3 — Registros

- [ ] Define the log-source registry and exact allow-list.
- [ ] Review privilege boundaries, symlinks, path traversal and file ownership.
- [ ] Implement bounded, read-only source discovery.
- [ ] Implement paginated text reading for supported files.
- [ ] Add search and reliable severity/time filters.
- [ ] Add rotated/compressed log support where safe.
- [ ] Add boot/kernel sources with clear availability semantics.
- [ ] Add optional live-follow with bounded polling.
- [ ] Add export of selected results.
- [ ] Test unreadable, missing, empty, oversized, rotated and malformed sources.
- [ ] Verify no GUI operation can edit, delete or truncate logs.

### Phase 4 — Protección

- [ ] Define supported browser/profile discovery and extension identity rules.
- [ ] Implement read-only browser and extension inventory.
- [ ] Add official-source links only after validating the extension identity and publisher.
- [ ] Define download inspection and hash/reputation provider boundaries.
- [ ] Define application/package security inventory.
- [ ] Select and integrate a real scanning engine before exposing antivirus scan actions.
- [ ] Define detection confidence and separate signature detections from heuristic findings.
- [ ] Design quarantine storage, access control, integrity and recovery before implementation.
- [ ] Design cleanup preview, exclusions and explicit confirmation.
- [ ] Add history and configuration only when backed by real operations and data.
- [ ] Ensure unavailable engines/sources are never shown as healthy protection.

### Phase 5 — Integration and final validation

- [ ] Check all top-level navigation and tab order.
- [ ] Check page titles, active navigation state and keyboard focus.
- [ ] Check timers start/stop only for the relevant active page.
- [ ] Check IPC remains read-only and rejects malformed/oversized responses.
- [ ] Check unavailable or missing data is never represented as PASS or clean.
- [ ] Check no duplicate feature views or conflicting refresh loops remain.
- [ ] Run relevant GUI activity tests and the full project test target.
- [ ] Build the optional GUI.
- [ ] Perform a manual GUI review at supported window sizes.
- [ ] Update GUI documentation and project status to reflect only completed work.

## 7. Recommended implementation order

1. Baseline build/test and map the current page constructors, indices and timers.
2. Create the six-section navigation skeleton.
3. Move existing pages into their target tabs, one at a time, without feature rewrites.
4. Implement Registros as a read-only capability with a carefully bounded source registry.
5. Implement Protección features in small independent increments, beginning with browser inventory.
6. Finish integration testing and update the GUI/operator documentation.

## 8. Change control

- Work on the existing `rebuild/minimal-pf-ssh` branch.
- Make one focused change per commit.
- After each commit, pull locally, build and run the relevant tests before starting the next change.
- Do not change the visual design unless explicitly requested.
- Do not remove existing functionality, tests, fixtures, scripts, corpora or benchmarks as part of navigation work.
- Do not modify daemon/runtime configuration or perform privileged system actions for a GUI-only task.
- Do not enable, disable, start, stop or restart system services.
- Do not add a GUI control until its backend operation, authorization model, error handling and read-only/mutating classification are defined.
- Keep the GUI's read-only IPC boundary intact unless a separately reviewed and explicitly authorized architecture change is approved.

## 9. Current progress

The six-section navigation skeleton is implemented, built, installed and manually checked by the user. Red y Firewall has five tabs. Its Interfaces tab now queries FreeBSD locally through native system APIs rather than relying on daemon IPC. The user checked the result against the host's actual interface information and confirmed it is correct. Seguridad and Servicios retain their grouped tabs. Tab-bar backgrounds were adjusted for light surfaces, and tab icons were added with stronger color contrast; the user confirmed the icons are clearly visible.

**Current roadmap status:** Phase 0 and Phase 1 are complete. In Phase 2, the Interfaces inventory has passed user verification against the host's real interfaces and addresses. Other moved views still require functional verification. The latest `make gui` completed successfully after the native interface query compile fixes. The earlier full `make test` completed successfully, with three root-only integration tests skipped because the run was not root. The next verification item is Red y Firewall / Resumen, followed by LAN / ARP.


### 0.1 Baseline captured on 2026-12-14

- Local branch synchronized with `origin/rebuild/minimal-pf-ssh`; baseline commit: `5d9d5d77`.
- Working tree was clean before the baseline build.
- `make gui`: completed successfully.
- `make test`: completed successfully. Three privileged integration tests reported SKIP because the run was not root: `test_readonly_ipc`, `test_ipc`, and `test_status`.
- Existing compiler warnings in `src/core.c`: overlength string literal (4227 bytes) and missing final newline. These are outside the GUI reorganization and are not changed here.
- No GUI source code has been modified in this baseline step.

### 0.2 GUI implementation map

| Concern | Current implementation |
|---|---|
| Main page stack | `QStackedWidget *pages` in `AirBotzDashboard` |
| Navigation | Six checkable buttons stored in `nav`; named page indices map to Inicio, Red y Firewall, Seguridad, Protección, Servicios and Registros |
| Page constructors | `dashboardPage()`, `networkPage()`, `auditPage()`, `vulnerabilityPage()`, `integrityPage()`, `firewallPage()`, `servicesDemoPage()`, and `demoIntegrationPage()` |
| Current page order | 0 Inicio, 1 Red y Firewall, 2 Seguridad, 3 Protección, 4 Servicios, 5 Registros |
| Quick links | Dashboard shortcuts target the Red y Firewall section and the appropriate Seguridad tabs through named page/tab mappings |
| Services refresh | 30-second timer; active only while the current top-level page is `PageServices` (4) |
| Firewall refresh | 15-second timer; refreshes only while Red y Firewall is active and its Firewall tab is selected |
| Network refresh | 5-second timer; currently runs continuously |
| Initial refresh | Network, audit, vulnerability, dashboard and firewall refreshes are requested during construction |
| IPC data families | `STATUS`, `LAN_PAGE`, `CONNECTIONS_PAGE`, `AUDIT_PAGE`, `VULN_PAGE`, `INTEGRITY_SUMMARY`, `INTEGRITY_RESULT`, `PF_RULES_PAGE`, `SERVICES_PAGE`, and `INTERFACES_PAGE` |

**Navigation implementation:** named top-level page constants and nested `QTabWidget` containers now group existing pages. Quick links select the corresponding nested tab. Service and PF refresh guards use the new navigation mapping. The GUI's interface inventory is local and does not use the daemon IPC command. The daemon-side `INTERFACES_PAGE` handler remains separate and is not required by the GUI.

**Implementation commits:** `4647b3a7` (six-section navigation and grouping), `5b4686e4` (initial title alignment), and `a7d6a2c8` (restore Services page in the navigation stack). Local validation on FreeBSD: `make gui` and `make test` completed successfully; `sudo make install-gui` completed successfully. `test_readonly_ipc`, `test_ipc` and `test_status` were skipped because root privileges were unavailable. User manually confirmed the six sections and four Servicios tabs are visible.

**Visual baseline:** no screenshot was supplied. The source-level review above is the available baseline; visual comparison remains pending manual review after the first navigation build.


**Latest UI verification:** commit `371dec28` adds higher-contrast tinted icons to the nested tabs. The user confirmed the result is visually clear; the local `make gui` build completed without warnings or errors.


**Native interface discovery:** commits `dc7aa75b`, `a2bd688e` and `8dce1ebb` moved interface enumeration into the GUI using FreeBSD APIs and fixed the platform-specific compile issues. The user pulled the fix, built `make gui` successfully, launched the dashboard and confirmed the displayed interface information is correct.

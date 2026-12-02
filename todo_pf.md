# AirBotz — Network Reconnaissance, Scan Classification and LAN Spoofing TODO

Branch: `rebuild/minimal-pf-ssh`  
Created: 2026-12-01  
Target platform: FreeBSD 15.1  
Status: **IN PROGRESS — native BPF capture, Ethernet/VLAN ARP and IPv4 TCP/UDP parsing, gateway monitoring, basic ARP conflict alerts, and vertical, horizontal and distributed-source TCP/UDP scan correlation are implemented. Host discovery, handshake-aware classification and comprehensive ARP poisoning detection remain outstanding.**

This document defines the next major capability for AirBotz. It supplements `AUDIT_TODO.md`; it does not replace the current SSH/PF implementation inventory. The goal is to extend the existing single AirBotz daemon with passive network observation, network-scan classification and LAN address-spoofing alerts.

## 1. Product objective

AirBotz should observe network traffic visible to the protected FreeBSD host and identify:

1. Host and port discovery activity.
2. Port-scan techniques and scan patterns compatible with common tools such as Nmap.
3. Service/version reconnaissance and recognizable vulnerability-probe patterns.
4. Host/network sweeps and multi-target reconnaissance.
5. ARP spoofing/poisoning indicators, including activity while the host is connected through Wi-Fi (for example, interface `wlan0`).
6. Changes in local IP-to-MAC mappings, especially for the default gateway.

The system must report what was actually observed, the evidence supporting a classification, and visibility limitations. It must not claim certainty about the scanner/tool or claim a successful exploit based only on probes.

**Initial scope is passive detection and alerting.** Do not automatically block scan sources or alter ARP/network configuration as part of this feature. Blocking, quarantine or active countermeasures require a separate explicit policy and design.

## 2. Current baseline — PARTIALLY IMPLEMENTED

The current branch includes the existing host-based SSH monitor plus an integrated passive network-capture path. Native FreeBSD BPF capture, Ethernet/VLAN ARP and IPv4 TCP/UDP parsing, gateway monitoring, basic ARP conflict alerts, vertical/horizontal/distributed scan correlation, TCP Connect handshake classification and TCP scan response evidence are present. The following capabilities remain incomplete:

- IPv4 ICMP echo, TCP SYN and UDP host-discovery sweeps, plus ARP who-has sweeps, are now detected; IPv6/ICMPv6 discovery remains outstanding.
- No full network-block sweep or slow-scan campaign detection; distributed-source correlation is currently limited to a common destination, interface, protocol and TCP-flag signature within one configured window.
- TCP Connect classification is implemented using a completed three-way handshake correlated with a same-source/same-target multi-port SYN campaign. TCP SYN/ACK and RST responses are correlated with active TCP scan campaigns. ICMP destination-unreachable responses quoting original UDP probes are correlated with alerted UDP campaigns and report closed, administratively filtered or generic unreachable evidence.
- No service/version-probe or vulnerability-probe fingerprinting.
- ARP conflict detection is basic and first-observation based; trusted baselines, flip-flop, unsolicited-reply and local-IP conflict detection remain outstanding.
- Actual `wlan0` driver/link-type visibility has not yet been validated on the target host.
- Per-signature scan counters and richer event/alert inspection remain outstanding; vertical, horizontal, distributed and IPv4 host-discovery finding counters plus bounded-state occupancy/evictions are exposed in STATUS.

Do not mark any item implemented merely because its design, configuration sample or test fixture exists.

## 3. Capture architecture

### 3.1 Single-daemon integration

- Add network capture as an internal subsystem of the existing AirBotz daemon.
- Keep the existing `service airbotz`, rc.d script, executable, install prefix and control socket.
- Do not create a second daemon, second service, second installation directory or independent network-monitor executable.
- Keep SSH collection/detection/blocking and the address manager intact.
- Network capture failure must be visible in status/logs; it must not silently report healthy monitoring with no packet source.
- Define clean startup, shutdown, descriptor cleanup and interface-change handling.

### 3.2 FreeBSD packet source

Investigate and choose the production capture interface for FreeBSD 15.1:

- Prefer a supported native BPF capture implementation or libpcap-backed capture, based on the actual FreeBSD toolchain/runtime and dependency availability.
- Do not assume Linux-only APIs such as AF_PACKET, netlink, iptables or Linux interface names.
- Use bounded nonblocking or timeout-based reads so packet capture cannot stall SSH processing, IPC, or temporary-ban expiry.
- Handle BPF buffer sizing, read alignment, capture truncation, link-layer header types, interface disappearance and reappearance.
- Validate packet lengths before every header access; handle VLAN tags and supported encapsulations safely.
- Apply capture filters only when they preserve the packet classes required by enabled detectors. ARP must not be accidentally excluded by an IP-only filter.
- Avoid shell command construction for interface discovery or capture setup.
- Decide whether capture uses one descriptor per interface or a managed set of descriptors; document resource limits.
- Do not require promiscuous mode by default. Explain any mode required for a specific feature.
- Record capture drops, malformed/truncated frames, read errors, interface state and last-packet timestamps.

### 3.3 Interface selection and Wi-Fi

- Support explicit configured interface names, including `wlan0`.
- Support an opt-in automatic mode that discovers eligible active interfaces, rather than silently assuming a name.
- Exclude loopback by default.
- Identify each observation with its ingress interface and link-layer type.
- Detect interface disappearance, rename/recreation and link-state changes; reopen capture safely.
- Document permissions/capabilities required by the daemon on FreeBSD.
- Normal Wi-Fi client/managed mode should be supported for traffic visible to the host, including broadcast ARP frames delivered to that station.
- Do not claim that a normal Wi-Fi client can see all unicast traffic between other wireless clients. A station normally sees only traffic delivered to it and relevant broadcasts/multicasts.
- Monitor mode is optional and separate. Do not silently switch a production WLAN interface into monitor mode, disconnect the host, or change its channel.
- If monitor mode is later supported, it must be explicitly configured, use a dedicated compatible interface where possible, and account for 802.11 radiotap/802.11 frame decoding. It is not required for the initial ARP-poisoning detector.
- Do not assume the interface is named `wlan0`; use the configured/discovered interface list.

### 3.4 Packet decoding and normalization

Create a bounded normalized packet/event representation containing only fields needed by detectors:

- Timestamp (monotonic time for rolling windows; wall-clock timestamp for logs).
- Interface name and link-layer type.
- Source/destination MAC when available.
- EtherType and VLAN metadata where present.
- IP version, source/destination IP, transport protocol.
- Source/destination ports for TCP/UDP.
- TCP flags, sequence/acknowledgement metadata only where required.
- ICMP/ICMPv6 type and code.
- Packet length and truncation/parse status.

Requirements:

- Validate Ethernet, VLAN, IPv4, IPv6, TCP, UDP, ICMP and ARP header lengths and offsets.
- Handle IPv4 fragments and IPv6 extension headers conservatively. Do not infer transport ports when the relevant header is not present.
- Bound packet size, parser work, state tables and per-source cardinality.
- Reject malformed packets without crashing or poisoning detector state.
- Avoid retaining payloads by default. Initial detection should rely on packet headers and bounded protocol signatures.
- Clearly mark fields unavailable due to truncation, fragmentation, unsupported link type or capture visibility.

## 4. Network reconnaissance and scan classification

The detector should classify observed behaviour, not merely count packets. Each rule needs independent configurable windows/thresholds, bounded state, evidence and a clear statement of what it can and cannot infer.

### 4.1 Host discovery

Detect patterns consistent with host discovery:

- ICMP echo request sweeps across many destination addresses.
- ARP who-has sweeps across many local IPv4 addresses.
- TCP SYN/ACK probes to common ports across multiple hosts.
- UDP probes across multiple hosts/ports.
- Repeated discovery attempts from one source over a configurable interval.

Report the observed protocol, destination count, address range/cardinality, time window and source. Do not label ordinary DHCP/ARP neighbour activity as a host sweep without supporting rate/pattern evidence.

### 4.2 TCP port scanning

Classify distinct scan signatures where evidence is sufficient:

- SYN scan pattern (compatible with Nmap `-sS`): repeated SYN probes to multiple ports, with little/no completed handshake.
- TCP connect scan pattern (compatible with `-sT`): repeated completed or attempted TCP handshakes across ports.
- FIN scan pattern (compatible with `-sF`): FIN-only probes and corresponding response patterns.
- NULL scan pattern (compatible with `-sN`): TCP probes with no control flags.
- Xmas scan pattern (compatible with `-sX`): FIN/PSH/URG combinations.
- ACK scan pattern (compatible with `-sA`): ACK probes across ports, useful for observing filtering behaviour.
- Window/Maimon or other variants only if a robust signature can be defined from observed traffic.

Do not classify a single unusual packet as a scan. Use sequence, cardinality, timing, response pattern and target/port distribution. A remote passive observer may not see both directions; expose partial visibility.

### 4.3 UDP and SCTP scanning

- Detect UDP probes to many ports on one host and/or one port across many hosts.
- Correlate ICMP destination-unreachable/port-unreachable responses where visible.
- Detect SCTP INIT and other recognizable SCTP probe patterns if protocol support is implemented.
- Keep UDP scan confidence lower when responses are absent or filtered.
- Do not treat normal DNS, NTP, DHCP or application traffic as scanning solely because UDP is used.

### 4.4 Scan geometry and campaign patterns

Classify the target distribution independently of the probe technique:

- **Vertical scan:** one source probes many ports on one destination.
- **Horizontal scan:** one source probes the same/few ports across many destinations.
- **Block/network sweep:** one source probes many addresses and ports.
- **Sparse/slow scan:** low-rate probes distributed over a longer window.
- **Multi-source/distributed scan:** multiple visible source IPs probe the same target/port set in a correlated interval. This is an indicator only; do not assert common ownership.
- **Repeated reconnaissance:** recurring scan episodes from the same source or against the same asset.

Track source, target, unique ports, unique hosts, probe counts, first/last observation, window, protocol mix and evidence. Use bounded cardinality structures and explicit eviction/partial-visibility counters.

### 4.5 Nmap-compatible technique classification

- Map observed signatures to descriptions such as `nmap_syn_scan_compatible`, `nmap_connect_scan_compatible`, `nmap_fin_scan_compatible`, `nmap_null_scan_compatible`, `nmap_xmas_scan_compatible`, `nmap_ack_scan_compatible`, `nmap_udp_scan_compatible` and `nmap_host_discovery_compatible`.
- These labels mean **traffic pattern compatible with** a technique; they do not prove Nmap generated it.
- Nmap timing templates, packet randomization, decoys, fragmentation, source spoofing, proxies and OS/version differences can alter observed signatures.
- If the evidence cannot distinguish techniques, report a generic TCP/UDP scan classification rather than guessing.

### 4.6 Service/version reconnaissance

Identify repeated protocol-specific probes and service-identification patterns where reliable:

- Common service handshake/banner probes.
- HTTP method/path probing and recognizable server fingerprinting patterns.
- TLS ClientHello metadata patterns when visible without decrypting payload.
- DNS, SMB, SSH, SMTP, FTP, SNMP and database protocol discovery attempts where safe protocol parsers/signatures are available.
- Repeated connection attempts to identify service availability and versions.

Keep protocol decoders modular. Do not add a large unbounded payload parser to the packet hot path. Do not claim a precise software version unless the observed response actually provides it.

### 4.7 Vulnerability/exploit-probe indicators

- Add signatures only for well-defined, observable protocol patterns with documented false-positive risks.
- Separate generic service reconnaissance from exploit-attempt indicators.
- Record the signature/rule ID and exact evidence fields that caused the finding.
- Never report “exploited” or “compromised” solely because a request resembles an exploit probe.
- Keep signature data/versioning separate from packet decoding and make it updateable through normal repository releases.
- Do not introduce unsafe active probing or exploit execution.

## 5. ARP spoofing / poisoning detection — REQUIRED FEATURE

This is a first-class requirement, including when the FreeBSD host is connected to Wi-Fi through `wlan0`.

### 5.1 ARP observation

- Capture and decode ARP on every configured/eligible interface where the link type exposes ARP.
- Track IPv4-to-MAC observations per interface and local Layer-2 segment.
- Track the default gateway IPv4 address and its observed MAC address per interface.
- Discover the local IPv4 address, subnet and gateway from supported FreeBSD interface/routing information, or allow explicit configuration when automatic discovery is ambiguous.
- Keep separate neighbour state for different interfaces/VLANs; do not merge unrelated Layer-2 segments.
- Record first-seen/last-seen timestamps and observation counts for each mapping.
- Do not assume that a single observed ARP packet proves poisoning.

### 5.2 Poisoning indicators and alerts

Implement independent indicators with evidence:

1. **Gateway MAC changed:** the gateway IP is observed mapping to a different MAC than the established baseline.
2. **Conflicting IP-to-MAC mapping:** one IPv4 address is repeatedly advertised by multiple MAC addresses on the same interface/segment.
3. **Duplicate address claim:** unsolicited or repeated ARP announcements claim an IP already associated with another MAC.
4. **Unsolicited ARP reply:** ARP replies are observed without a matching recent request from this host, treated as a weak indicator unless combined with other evidence.
5. **Gratuitous ARP anomaly:** unexpected gratuitous ARP announces a changed mapping, especially for the gateway or another protected local address.
6. **ARP reply race/flip-flop:** an IP mapping alternates between MAC addresses repeatedly in a short configurable window.
7. **Suspicious gateway impersonation:** a non-baseline MAC claims the configured gateway IP.
8. **ARP probe/scan:** one source sends ARP requests for many local addresses at an unusual rate; classify separately from poisoning.
9. **Multiple gateway claims:** multiple MACs claim the same configured gateway IP.
10. **Local identity conflict:** another MAC claims the host's own configured IPv4 address.

For each alert include:
- Alert/rule ID and severity.
- Interface (for example `wlan0`).
- Claimed IPv4 address.
- Previous and newly observed MAC addresses, if known.
- Sender/target protocol addresses from the ARP frame.
- Whether the frame was a request, reply or gratuitous announcement.
- First/last seen, count and detection window.
- Baseline source and age (learned, configured or operator-confirmed).
- Confidence/evidence category and visibility limitations.

### 5.3 Baseline and trust model

- Build a passive initial baseline from repeated observations, but do not immediately treat the first packet as permanently trusted.
- Give the operator a way to configure trusted gateway IP/MAC pairs and important static IP/MAC mappings.
- Distinguish configured/confirmed baselines from automatically learned baselines in alerts.
- Persist confirmed baseline data safely under the existing AirBotz storage directory, with versioned format and validation.
- Do not automatically replace a confirmed gateway MAC when a conflicting claim appears.
- Provide an explicit baseline reset/relearn procedure.
- Handle legitimate MAC changes caused by router replacement, mesh roaming, Wi-Fi reconnects, DHCP changes, failover and virtual IP/HA gateways. Report the conflict; do not silently suppress it.
- Allow per-interface trusted mappings; a mapping trusted on one VLAN/interface must not be trusted on another.

### 5.4 Wi-Fi / wlan0 limitations and behaviour

- The detector must work on a normal associated Wi-Fi client interface such as `wlan0`, provided FreeBSD/BPF delivers the relevant ARP frames.
- ARP broadcasts are generally visible to stations on the same WLAN/VLAN, so gateway and local address-claim monitoring is useful in ordinary client mode.
- It cannot guarantee visibility of unicast ARP exchanges or all traffic between other wireless clients, depending on AP isolation, bridging, VLANs, driver and capture mode.
- It cannot detect poisoning on a different VLAN or behind a router unless relevant packets reach this host.
- WPA encryption does not grant visibility into other stations' traffic; normal interface capture sees traffic delivered to this station after the OS/driver's normal processing.
- Do not require monitor mode for ordinary gateway ARP conflict detection.
- If ARP frames are not delivered by a particular WLAN driver/BPF link type, report `arp_visibility=limited/unavailable` rather than claiming the LAN is clean.
- Detect interface reconnect and reset transient observation windows without discarding confirmed baselines.
- Never change Wi-Fi association, channel, mode or credentials automatically.

### 5.5 ARP response and remediation

Initial release is alert-only:
- Do not send corrective ARP replies.
- Do not poison/refresh neighbour caches.
- Do not change routes, gateway settings or interface configuration.
- Do not automatically block the alleged MAC/IP through PF; PF is IP-layer and cannot reliably resolve Layer-2 identity.
- Provide operator guidance in the alert log/status for confirming the gateway MAC using a trusted router/AP/admin source.
- Any future active remediation must be opt-in, separately designed and safe against false positives and legitimate gateway failover.

### 5.6 IPv6 neighbour spoofing follow-up

ARP is IPv4-only. Add a later, separately scoped detector for IPv6 Neighbor Discovery spoofing:
- Neighbor Advertisement conflicts and unsolicited advertisements.
- Router Advertisement anomalies and rogue router indicators.
- Duplicate IPv6 address detection conflicts.
- Per-interface IPv6 neighbour baseline.
Do not label IPv6 ND events as ARP.

## 6. Detection engine and event model

- Reuse the project's bounded-state and explicit-statistics design principles, but do not force network events into SSH-specific structs/modules.
- Introduce a network event model with event type, source/destination identities, interface, protocol, evidence, timestamps and confidence category.
- Keep packet decoding separate from scan/ARP correlation rules.
- Use monotonic time for rolling windows so wall-clock corrections do not corrupt rate calculations.
- Give every detector its own configurable window and thresholds.
- Define bounded capacities for per-source, per-target, per-port, ARP-neighbour and campaign state.
- Expose eviction, partial visibility, capture loss and malformed-packet counts.
- Make duplicate alert suppression configurable and ensure suppression does not hide continued/repeated activity indefinitely.
- Distinguish an alert episode from every individual packet.
- Preserve enough evidence in logs to explain why an alert fired without storing packet payloads.

### 6.1 Initial event categories

At minimum:
- `network_host_discovery`
- `network_tcp_syn_scan`
- `network_tcp_connect_scan`
- `network_tcp_fin_scan`
- `network_tcp_null_scan`
- `network_tcp_xmas_scan`
- `network_tcp_ack_scan`
- `network_udp_scan`
- `network_sctp_scan` (when supported)
- `network_vertical_scan`
- `network_horizontal_scan`
- `network_network_sweep`
- `network_service_reconnaissance`
- `network_vulnerability_probe`
- `arp_gateway_mac_changed`
- `arp_ip_mac_conflict`
- `arp_unsolicited_reply`
- `arp_gratuitous_anomaly`
- `arp_mapping_flip_flop`
- `arp_gateway_impersonation`
- `arp_address_sweep`
- `arp_local_ip_conflict`
- `network_capture_degraded`

### 6.2 Severity and confidence

- Severity describes operational priority; confidence describes strength of evidence. Do not conflate them.
- Use explicit categories (for example informational/low/medium/high/critical and weak/moderate/strong evidence) with documented criteria.
- A gateway IP claimed by a new MAC against a confirmed baseline should be high priority, but still identify the possibility of legitimate failover/replacement.
- A single unsolicited ARP reply is weak evidence.
- A repeated multi-port SYN pattern is stronger scan evidence than one SYN packet.
- Do not fabricate numeric probabilities.

## 7. Configuration

All runtime behaviour must come from the active configuration file, not hardcoded enable flags or hidden defaults. Defaults may be supplied by the sample config only when documented and validated.

Proposed configuration groups (final key names to be fixed during implementation):

### 7.1 Capture

- `network_capture_enabled` (explicit true/false; initial default in shipped sample should be false until capture is implemented and deliberately enabled).
- `network_interfaces` (comma-separated explicit interface list; support `wlan0`; define `auto` semantics if provided).
- `network_capture_promiscuous` (false by default).
- `network_capture_buffer_bytes`.
- `network_capture_poll_timeout_ms`.
- `network_capture_max_packet_bytes`.
- `network_capture_max_interfaces`.
- `network_capture_payload_capture` (false; initial detectors should not need payload retention).

### 7.2 Scan detection

- Independent enable flags for host discovery, TCP scan families, UDP/SCTP, scan geometry, service reconnaissance and vulnerability-probe signatures.
- Independent rolling windows and thresholds for packets, unique ports, unique hosts, per-source rates and campaign cardinality.
- State-capacity/eviction limits and alert suppression/cooldown settings.
- Explicit policy for RFC1918/local-only versus all observed destinations; do not hardcode a single network range.

### 7.3 ARP

- `arp_gateway_monitor_enabled` (implemented; explicit true/false; shipped sample enables it).
- `arp_interfaces` or reuse the network interface selection with independent ARP enablement.
- `arp_gateway_ipv4` (optional explicit gateway per interface).
- `arp_trusted_gateways` (interface + IPv4 + MAC mappings).
- `arp_trusted_mappings` (optional protected static IP/MAC pairs).
- `arp_baseline_mode` (learned/strict/configured; exact semantics to be defined).
- Independent thresholds/windows for mapping changes, unsolicited replies, flip-flops and ARP sweeps.
- `arp_baseline_persist` and safe reset/relearn operation.
- Validate MAC syntax, IPv4 syntax, interface names, list sizes, duplicate entries and conflicting configuration.
- If ARP detection is enabled but no ARP-capable capture source is active, report it as unavailable/degraded, not enabled-and-healthy.

Do not add all proposed keys until their runtime implementation exists. Do not ship decorative config keys that have no effect.

## 8. STATUS, logs and operator interface

Extend the existing IPC `STATUS` response and `airbotz status` output without breaking existing fields:

- Network capture enabled/disabled/degraded.
- Number of active capture interfaces and their names.
- Per-interface link/capture state and last packet time.
- Capture packet counts, drops, malformed/truncated frames and read errors.
- Network detector active-state count, evictions and partial-visibility flag.
- Per-category scan finding counters.
- ARP observation count, neighbour-map count and baseline status.
- ARP conflict/poisoning indicator counters, including gateway MAC changes.
- Whether `wlan0` is selected and whether ARP visibility is available on it.

Logs should use stable machine-readable key/value fields and include interface, source, target, protocol, classification, evidence, severity, confidence and time window. Avoid dumping full packet payloads or credentials.

Add read-only commands only if needed to inspect alerts/baselines; do not create an alternate control daemon. Any command that changes trusted baselines must be root-only, validated, logged and explicit.

## 9. Resource use, security and failure behaviour

- Capture and detector state must have hard memory/CPU limits.
- A flood must not cause unbounded allocations, unbounded logs or starvation of SSH/PF/IPC work.
- Use monotonic clocks for windows and explicit wall-clock timestamps for operator display.
- Handle interface hotplug/reconnect and capture descriptor failure.
- Keep packet capture privilege exposure as small as practical; document whether privilege separation is feasible within the current daemon design.
- Treat all packet bytes as hostile input. Bounds-check before parsing and avoid alignment-dependent unsafe casts.
- Do not store packet payloads by default.
- Ensure shutdown closes all capture descriptors and restores any changed process state.
- If network capture fails, SSH monitoring and existing blocking should continue if possible; status must report the network subsystem failure.
- If one interface fails, continue capturing on other configured interfaces and report partial visibility.
- Do not let network detection directly alter PF tables in this phase.

## 10. Implementation phases and completion criteria

### Phase 0 — Build/runtime decision

- [x] Select native FreeBSD BPF (`/dev/bpf`) rather than adding a `libpcap` dependency. This keeps installation self-contained and uses the kernel capture interface directly.
- [x] Define the first supported link type as Ethernet (`DLT_EN10MB`), including VLAN-tagged Ethernet frames. Other link types must be reported unsupported rather than decoded incorrectly.
- [x] Define bounded capture reads, per-interface descriptors and packet callback lifetime.
- [ ] Confirm the implementation against the target host's FreeBSD 15.1 headers, BPF device permissions and actual `wlan0` driver/link type.
- [ ] Complete interface selection and daemon-loop integration.

**Decision:** native BPF is the capture backend. No promiscuous mode is enabled by the capture opener. The module refuses unsupported link types and does not silently reinterpret them as Ethernet.

**Phase 0 is design-selected; target-host validation remains outstanding.**

### Phase 1 — Capture engine

- [x] Add the native BPF capture API and bounded BPF record walker (`include/net_capture.h`, `src/net_capture.c`).
- [x] Add the capture module to the production build.
- [x] Add explicit `network_capture_enabled`, `network_interfaces` and `network_capture_buffer_bytes` configuration. Capture remains disabled unless enabled in the active config.
- [x] Add configured interface selection (up to 16 interface names, including `wlan0`).
- [x] Add native BPF open/read/close, nonblocking bounded reads, malformed-record checks and safe descriptor cleanup.
- [x] Integrate capture polling into the existing daemon loop; capture failures do not stop SSH/PF/IPC.
- [x] Expose capture state, active/configured interface counts and packet/byte/ARP/IPv4/IPv6/read-error/malformed counters in STATUS.
- [x] Decode Ethernet/VLAN ARP headers (Ethernet/IPv4 ARP request and reply) with strict bounds checks.
- [x] Decode IPv4, TCP and UDP headers safely, including IPv4 options, VLAN tags, fragmentation and truncated transport headers.
- [ ] Decode IPv6 and ICMP headers safely.
- [ ] Decode and support additional link types (including the actual FreeBSD `wlan0` link type where required).
- [ ] Detect interface down/up, removal and reappearance.
- [x] Track kernel BPF receive/drop counters, userspace truncation, malformed records and read errors in STATUS.

**Current state:** vertical TCP/UDP scan correlation is implemented as an opt-in, alert-only detector with a configurable rolling window and unique-port threshold. Horizontal sweep detection and bounded distributed-source campaign correlation are implemented as alert-only findings. Basic host discovery is implemented for IPv4 ICMP echo, TCP SYN, UDP probes and ARP who-has sweeps. IPv6 discovery remains outstanding. TCP Connect behavior is correlated through TCP sequence numbers: one completed handshake upgrades a same-source/same-target multi-port SYN campaign to `tcp_connect_scan_compatible`; closed-port-only probes remain ambiguous and retain the generic SYN-compatible classification. Reverse-direction TCP SYN/ACK and RST packets are correlated with recent matching scan campaigns and logged as `SCAN_RESPONSE`; SYN/ACK indicates an open target port, RST indicates a closed port for SYN/FIN/NULL/Xmas campaigns, and RST indicates an unfiltered target for ACK scans. Absence of a response is not classified as a port state. This response evidence does not prove Nmap identity. The daemon has an opt-in BPF capture path integrated into its normal loop. It decodes Ethernet/VLAN ARP and IPv4 TCP/UDP headers and exposes IPv4/IPv6/TCP/UDP counters. TCP/UDP decoding feeds opt-in vertical, horizontal and distributed-source scan detectors. ICMP destination-unreachable messages are decoded sufficiently to extract the quoted original IPv4/TCP-or-UDP tuple; quoted UDP responses are matched to active UDP scan campaigns and logged as `UDP_SCAN_RESPONSE`. The three detectors use separate bounded state tables, a shared configured window and independent port/host/source thresholds. Their findings are alert-only; host discovery and TCP Connect correlation remain alert-only. ARP conflict alerts are implemented against a first-observed mapping, but the complete ARP-poisoning feature set remains outstanding. FreeBSD 15.1 compilation and the target WLAN driver's BPF link type still require confirmation on the user's host.

### Phase 2 — ARP poisoning alerts (including wlan0)

- [x] Add bounded per-interface IPv4/MAC observations (256 neighbour entries total).
- [x] Add alert-only IP-to-MAC conflict detection against the first observed mapping.
- [x] Add gratuitous ARP mapping-conflict classification.
- [x] Identify the active default IPv4 gateway and interface through FreeBSD routing information.
- [x] Read the gateway MAC from the FreeBSD ARP neighbour cache without packet capture.
- [x] Persist the first observed gateway/interface/IP/MAC tuple atomically under the existing storage directory, explicitly marked unconfirmed.
- [x] Alert-only on gateway route/interface/MAC changes; never overwrite the saved baseline automatically.
- [ ] Add an explicit operator trust/confirm and controlled baseline replacement command.
- [ ] Add unsolicited reply indicators and ARP request/reply correlation.
- [ ] Add mapping flip-flop and local-IP conflict detection.
- [ ] Add ARP sweep detection as a separate reconnaissance finding.
- [ ] Add trusted gateway/static mapping configuration.
- [ ] Persist confirmed baselines with safe versioned storage.
- [ ] Add explicit baseline reset/relearn operation.
- [ ] Add `wlan0` visibility/degraded-state reporting and document Wi-Fi limitations.
- [ ] Ensure all ARP findings are alert-only.

**Current state:** packet-based ARP observations remain available only when BPF capture is enabled. Independently, the optional `arp_gateway_monitor_enabled` feature polls the FreeBSD default IPv4 route and ARP cache, persists the first resolved gateway tuple as an unconfirmed baseline, and emits alert-only changes. It does not silently replace the baseline. Operator confirmation/relearn commands, multiple simultaneous gateway baselines and `wlan0` target-host validation remain outstanding.

### Phase 3 — Core scan detection

- [x] Implement IPv4 host discovery detection for ICMP echo, TCP SYN and UDP probes across multiple destinations (alert-only, bounded state, shared configured host threshold/window).
- [x] Implement ARP who-has sweep detection using sender MAC/interface identity and bounded target cardinality.
- [ ] Extend host discovery to IPv6/ICMPv6 and additional TCP response-aware patterns.
- [ ] Implement network-block sweep correlation across multiple destination addresses and ports.
- [ ] Extend distributed-source correlation beyond one common destination/signature and add campaign expiry/episode handling.
- [x] Implement vertical TCP/UDP scan detection for SYN, FIN, NULL, Xmas and ACK signatures (alert-only; bounded per-source/target state).
- [x] Implement horizontal TCP/UDP sweep detection (alert-only, per-source/target-set state).
- [x] Classify SYN-only signatures as SYN-scan-compatible (not proof of Nmap).
- [x] Correlate TCP SYN, SYN-ACK and final ACK sequence numbers; classify a multi-port SYN campaign as `tcp_connect_scan_compatible` when at least one probed port completes the three-way handshake. This supports scans with mostly closed ports and one/few open ports. Closed-port SYN/RST attempts remain indistinguishable from raw SYN probes at the target's packet boundary.
- [x] Classify FIN, NULL, Xmas and ACK flag signatures in vertical scan episodes.
- [x] Classify UDP multi-port vertical scans; ICMP response correlation remains outstanding.
- [x] Correlate reverse-direction TCP SYN/ACK and RST responses with active scan campaigns; log target-port evidence as open, closed or unfiltered where the response semantics support it. Silence remains unknown/filtered and is never treated as proof.
- [ ] Implement network sweep and slow-scan patterns.
- [x] Implement bounded distributed-source correlation against a common destination and scan signature (alert-only, configurable source threshold).
- [x] Add config-driven scan enablement, rolling window, unique-port, unique-host and unique-source thresholds with alert evidence.
- [x] Expose vertical, horizontal and distributed finding counters plus bounded-state occupancy/evictions in STATUS.
- [ ] Add independent per-signature policy.

**Complete when:** representative traffic patterns are classified by technique and scan geometry, with partial visibility and ambiguous cases reported honestly.

### Phase 4 — Nmap/service reconnaissance

- [ ] Add Nmap-compatible labels for supported scan patterns without claiming tool identity.
- [ ] Add SCTP scan recognition where capture/protocol support justifies it.
- [ ] Add service/version reconnaissance signatures incrementally.
- [ ] Add TLS/HTTP and selected common-service metadata/probe recognition.
- [ ] Add a versioned vulnerability-probe signature catalogue with evidence and false-positive notes.
- [ ] Separate reconnaissance from exploit-attempt indicators.
- [ ] Do not claim successful exploitation without independent evidence.

**Complete when:** supported service probes and vulnerability indicators have documented signatures, bounded parsers and explicit confidence/evidence semantics.

### Phase 5 — Operations and SSH correlation

- [ ] Extend STATUS and machine-readable logs.
- [ ] Add bounded alert episode tracking and duplicate suppression.
- [ ] Correlate network scan episodes with later SSH events using source/destination/time evidence where meaningful.
- [ ] Do not automatically block based on network findings.
- [ ] Document configuration, interface permissions, Wi-Fi visibility and troubleshooting.
- [ ] Update `AUDIT_TODO.md` to distinguish implemented/partial/not implemented network capabilities.
- [ ] Add operator examples for `wlan0`, gateway baseline and scan alerts.

**Complete when:** network alerts are visible and explainable through the existing AirBotz service/CLI/logging, with no second daemon or duplicate installation path.

## 11. Explicit non-goals for this delivery

- Active Nmap scanning or running Nmap on behalf of the operator.
- Exploit execution, vulnerability exploitation or credential collection.
- Automatic PF blocking/quarantine based on scan or ARP alerts.
- Automatic ARP correction, gratuitous ARP transmission or neighbour-cache modification.
- Guaranteed visibility into all traffic on a switched LAN or Wi-Fi network.
- Wi-Fi decryption, cracking, rogue AP containment or mandatory monitor mode.
- Full IDS/IPS payload inspection or unrestricted packet recording.
- Claims that a scan was definitely generated by Nmap.
- Claims that a vulnerability probe succeeded or a host is compromised.
- Rewriting existing SSH parser/detection/blocking, PF manager, storage or service architecture.
- Adding config options before the code actually consumes them.

## 12. Delivery rules

- Implement production functionality in the existing repository and branch.
- Keep one daemon, one rc.d service and the existing `/usr/local` install layout.
- Do not create placeholder modules or decorative configuration.
- Do not mark planned work as implemented.
- Prefer completing a usable phase over adding a long list of unconnected stubs.
- Keep the operator informed of what works, what is limited by packet visibility, and what remains unimplemented.
- Update this TODO as phases are delivered; update `AUDIT_TODO.md` only when actual code changes alter the product inventory.

- [x] Reducir falsos positivos evidentes en clasificación de escaneos: ignorar destinos IPv4 multicast/broadcast, no clasificar ACK puros por geometría horizontal/distribuida y excluir respuestas UDP comunes (DNS, DHCP, NTP, QUIC, SSDP y mDNS) como firmas de escaneo.
- [x] Correlacionar ACK con flujos TCP cuyo three-way handshake se observó durante la captura y suprimirlos como escaneo; los flujos ya establecidos antes de iniciar la captura siguen siendo ambiguos.
- [ ] Afinar barridos ARP para distinguir actividad legítima del gateway de reconocimiento ARP.

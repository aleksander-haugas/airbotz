# Passive Network Capture and Reconnaissance

Status: partial, opt-in, alert-only. This document describes the existing native FreeBSD BPF path; it does not claim complete Nmap-compatible discovery or PF/pflog correlation.

## Activation and safety

Two independent settings control the path:

- `network_capture_enabled=true` opens BPF capture on the explicitly configured `network_interfaces`.
- `network_scan_detection_enabled=true` enables the bounded in-memory scan/host-discovery correlation logic.

Both are false in the shipped sample. Enabling detection without capture does not create packet visibility. Capture opens only configured interfaces, does not request promiscuous mode, and is not required for SSH/PF/IPC operation. A capture read failure retires that descriptor rather than stopping the daemon's other work.

## Packet parsing

The capture layer accepts Ethernet DLT only. The parser traverses supported VLAN tags and validates bounded packet lengths before reading protocol fields.

- IPv4: header/version/IHL/total-length checks; TCP and UDP ports; TCP flags and sequence metadata; ICMP type/code; selected quoted IPv4/TCP/UDP tuples from destination-unreachable messages; first-fragment port hints.
- IPv6: TCP and UDP metadata; up to eight supported extension headers; ICMPv6 error quotations; Neighbor Discovery and SEND option parsing.
- IPv6 fragments: bounded reassembly with eight contexts, a 30-second inactivity expiry and overlap/malformed-fragment rejection.
- ARP: Ethernet/IPv4 request and reply validation, sender/target mappings, probes and gratuitous-ARP identification.

General packet payloads are not archived. The SEND parser retains only bounded protocol fields/options needed for validation, including a bounded certificate object; it is not a general application-payload collector.

## Existing alert-only correlation

When scan detection is enabled, current logic includes IPv4 TCP/UDP vertical scan geometry, TCP horizontal/distributed geometry, slow and fragmented vertical patterns, selected ICMP/UDP response correlation, IPv4 ICMP-echo/TCP-SYN/UDP host discovery, ARP sweep tracking, IPv6 TCP scan/geometry indicators, and IPv6 UDP vertical scan correlation.

UDP host geometry is intentionally not promoted to horizontal/distributed scan findings because ordinary client datagrams to multiple services are ambiguous. These indicators are heuristic observations, not proof of malicious intent. Network findings do not add or remove PF entries, change routes, modify neighbour caches or disable interfaces.

STATUS exposes per-interface IPv6 UDP parser outcomes in `network_capture_interfaces`: `udp6_ok` counts IPv6 packets accepted by the UDP parser, `udp6_other` counts packets that are not accepted as UDP (including unsupported transport/fragment cases), and `udp6_bad` counts malformed IPv6 UDP/parser input. The same interface detail reports scan-detector exclusions separately: `udp6_scan_disabled`, `udp6_scan_addr_excluded`, `udp6_scan_src_multicast`, `udp6_scan_dst_multicast`, `udp6_scan_mdns_multicast`, `udp6_scan_other_multicast`, `udp6_scan_src_unspecified`, `udp6_scan_dst_unspecified`, `udp6_scan_bad_ports`, `udp6_scan_bad_mac`, `udp6_scan_bad_config`, and `udp6_scan_clock_errors`. The address sub-counters identify the first applicable address exclusion (source multicast, destination multicast, unspecified source, or unspecified destination); `udp6_scan_addr_excluded` remains their aggregate. For destination multicast, `udp6_scan_mdns_multicast` specifically counts packets sent to `ff02::fb` with UDP destination port 5353 (mDNS); `udp6_scan_other_multicast` counts source-multicast packets and destination-multicast packets that do not match that group/port. This is classification-only telemetry: mDNS and other multicast remain excluded from unicast vertical-scan correlation, and no UDP payload is inspected. These counters are cumulative since daemon start and count only the first applicable exclusion reason for each parsed UDPv6 packet. They do not expose packet addresses, ports, or MAC values. These counters distinguish packet visibility and parser results from scan-correlation eligibility. STATUS also exposes dedicated IPv6 UDP vertical-scan telemetry: `network_ipv6_udp_scan_observations` counts valid observations accepted by the correlation module (not all IPv6 UDP packets); `campaigns_started` counts newly allocated campaigns, including a new campaign after a source-MAC reset; `campaigns_expired` counts campaigns removed after the configured window; `evictions` counts capacity-driven replacement; `mac_resets` counts campaigns reset when the source Ethernet MAC changes; `threshold_alerts` counts first threshold crossings; and `active` is the current number of non-expired retained campaigns. The STATUS snapshot performs expiry using the monotonic clock, so idle campaigns disappear from `active` even when no further UDP packets arrive. Counters are process-lifetime totals and reset when the daemon restarts. They contain aggregate counts only, not addresses, ports or process identities.

## Explicit limitations

- No PF pflog reader or correlation with PF rule decisions.
- No complete Nmap-compatible taxonomy for SYN/FIN/NULL/Xmas/ACK/connect, UDP or SCTP scans.
- IPv6 UDP horizontal/distributed scan geometry is not implemented; vertical detection is bounded to one source/destination pair per interface and the configured observation window. A source Ethernet-MAC change resets that pair's campaign so ports observed under different layer-2 identities are not combined or attributed to the first MAC.
- No complete packet-rate or connection-fan-out model.
- No application-protocol inspection or vulnerability assessment.
- No promiscuous capture and no guarantee of visibility into traffic switched between other clients, isolated Wi-Fi stations or other VLANs.
- Ethernet link type is required. WLAN support depends on the interface's actual BPF DLT and has not been validated for every driver.
- Capture counters describe the local BPF observation point; they do not prove complete network visibility.

## Focused parser regression

The standalone synthetic packet test covers Ethernet/VLAN IPv4 TCP, IPv4 first-fragment port handling, malformed IPv4 headers, IPv6 TCP behind a Hop-by-Hop extension header, IPv6 UDP checksum and Ethernet source-MAC extraction, and rejection of an overlong IPv6 extension chain.

Run on the target FreeBSD build environment:

```sh
make tests/test_net_packet tests/test_network_ipv6_udp_scan
./tests/test_net_packet
./tests/test_network_ipv6_udp_scan
```

The parser test uses synthetic addresses and packets only. The correlation test supplies synthetic observations and monotonic timestamps to verify threshold crossing, duplicate-port suppression, destination/interface isolation, window expiry, input validation and source-MAC campaign reset. Neither test opens BPF, captures live traffic, alters interface state or generates scan traffic.

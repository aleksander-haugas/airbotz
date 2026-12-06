# PF verbose rules parser

The standalone parser consumes expanded output from pfctl -vvsr. It is read-only: it does not invoke pfctl, load rules, mutate tables or change firewall policy.

It retains bounded pass/block filter records, rule numbers, direction, address-family qualifier, quick/keep-state flags, wildcard source/destination, port/table indicators and available evaluation/packet/byte/state counters. Non-filter records such as scrub are counted separately.

Initial heuristics identify outbound pass rules with wildcard endpoints, inbound pass rules accepting any source for a port, family-qualified rules and PF table references. These are review indicators, not vulnerability or maliciousness verdicts.

PF may expand macros and lists, synthesize automatic tables and display optimized rules with generated names. Compiled output cannot reconstruct original source-file macros, rule provenance, anchor hierarchy or exact source rule ordering. A missing inet/inet6 qualifier is classified as family-unspecified, not proof of effective dual-stack reachability.

The parser rejects truncated lines, embedded NULs, malformed rule headers/counters, oversized output and capacity exhaustion. It is not yet wired into daemon STATUS and does not perform live PF collection.

Run:
make tests/test_pf_rules
./tests/test_pf_rules

#!/bin/sh
set -eu

repo_dir=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
airbotz="$repo_dir/airbotz"

expect_invalid()
{
    description=$1
    shift
    set +e
    "$airbotz" "$@" >/dev/null 2>&1
    result=$?
    set -e
    if [ "$result" -ne 2 ]; then
        echo "FAIL: $description returned $result, expected 2" >&2
        exit 1
    fi
}

expect_invalid "ARP malformed MAC" arp devices list-filtered 0 em0 GG:11:22:33:44:55
expect_invalid "ARP show-mac malformed MAC" arp devices show-mac GG:11:22:33:44:55
expect_invalid "ARP show-mac multicast MAC" arp devices show-mac 01:11:22:33:44:55
expect_invalid "IPv6 multicast MAC" ipv6 devices list-filtered 0 em0 01:11:22:33:44:55
expect_invalid "ARP zero MAC" arp devices list-filtered 0 em0 00:00:00:00:00:00
expect_invalid "IPv6 broadcast MAC" ipv6 devices list-filtered 0 em0 ff:ff:ff:ff:ff:ff
expect_invalid "ARP interface with whitespace" arp devices list-filtered 0 "em 0"
expect_invalid "IPv6 interface with slash" ipv6 devices list-filtered 0 "em/0"
expect_invalid "ARP interface too long" arp devices list-filtered 0 12345678901234567890123456789012
expect_invalid "IPv6 invalid sort order" ipv6 devices list-filtered 0 em0 - sideways
expect_invalid "ARP negative offset" arp devices list-filtered -1 em0
expect_invalid "ARP overflowing offset" arp devices list-filtered 18446744073709551616 em0
expect_invalid "IPv6 excessive offset" ipv6 devices list-filtered 513 em0
expect_invalid "IPv6 overflowing offset" ipv6 devices list-filtered 18446744073709551616 em0
expect_invalid "ARP list overflowing offset" arp devices list 18446744073709551616
expect_invalid "IPv6 list overflowing offset" ipv6 devices list 18446744073709551616
expect_invalid "ARP history overflowing offset" arp devices show-mac 02:11:22:33:44:55 18446744073709551616
expect_invalid "ARP show invalid IPv4" arp devices show 192.0.2.999
expect_invalid "ARP risk noncanonical IPv4" arp devices risk 192.0.2.1/24
expect_invalid "IPv6 show invalid address" ipv6 devices show not-an-ipv6-address
expect_invalid "IPv6 risk noncanonical address" ipv6 devices risk 2001:0DB8::1

echo "PASS: ARP/IPv6 inventory filter rejects malformed MACs, interfaces, offsets and sort orders"

PREFIX?=/usr/local
BINDIR?=$(PREFIX)/bin
LIBEXECDIR?=$(PREFIX)/libexec/airbotz
RCDIR?=/usr/local/etc/rc.d
CC?=cc
CXX?=c++
CXXFLAGS?=-O2 -pipe
CFLAGS+=-Iinclude -D_POSIX_C_SOURCE=200809L -std=c11 -Wall -Wextra -Wpedantic
LDFLAGS?=
SRC=src/main.c src/integrity_db.c src/integrity_signature.c src/integrity_baseline.c src/integrity_scan.c src/integrity_compare.c src/integrity_profile.c src/audit_engine.c src/vulnerability_inventory.c src/vulnerability_vuxml.c src/vulnerability_pkg.c src/pf/pf_rules.c src/resource_limits.c src/core.c src/ipc.c src/readonly_ipc.c src/config.c src/logger.c src/storage.c src/path_security.c src/address_manager.c src/pf/pf.c src/ssh/ssh.c src/ssh/ssh_parser.c src/ssh/ssh_detection.c src/ssh/ssh_blocking.c src/net_capture.c src/net_packet.c src/network_context.c src/network_ipv6_udp_scan.c src/arp_gateway.c src/notify_publisher.c
OBJ=$(SRC:.c=.o)

all: airbotz airbotz-integrity-sign

# Optional Qt 6 dashboard; excluded from the default build and test suite.
# The daemon's POSIX feature-test macro is intentionally not propagated to Qt:
# FreeBSD libc++ expects BSD-visible declarations such as isascii().
gui:
	@pkg-config --exists Qt6Widgets Qt6Network || { echo "Qt 6 Widgets/Network development files not found (pkg-config Qt6Widgets Qt6Network)" >&2; exit 1; }
	$(CXX) $(CXXFLAGS) -U_POSIX_C_SOURCE -std=c++17 -fPIC `pkg-config --cflags Qt6Widgets Qt6Network` -o airbotz-dashboard src/gui/main.cpp `pkg-config --libs Qt6Widgets Qt6Network`

# Standalone visual prototype with fictional data; no daemon or IPC dependency.
gui-prototype:
	@pkg-config --exists Qt6Widgets || { echo "Qt 6 Widgets development files not found (pkg-config Qt6Widgets)" >&2; exit 1; }
	$(CXX) $(CXXFLAGS) -U_POSIX_C_SOURCE -std=c++17 -fPIC `pkg-config --cflags Qt6Widgets` -o airbotz-ui-lab src/gui/prototype.cpp `pkg-config --libs Qt6Widgets`

# Offline Ed25519 detached signatures for exported integrity manifests.
airbotz-integrity-sign: tools/airbotz-integrity-sign.c
	$(CC) $(CFLAGS) -o $@ tools/airbotz-integrity-sign.c -lcrypto

tests/test_integrity_signature_verify: tests/test_integrity_signature_verify.c src/integrity_signature.c src/path_security.c include/integrity_signature.h include/path_security.h
	$(CC) $(CFLAGS) -o $@ tests/test_integrity_signature_verify.c src/integrity_signature.c src/path_security.c -lcrypto

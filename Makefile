PREFIX?=/usr/local
BINDIR?=$(PREFIX)/bin
LIBEXECDIR?=$(PREFIX)/libexec/airbotz
RCDIR?=/usr/local/etc/rc.d
CC?=cc
CXX?=c++
CXXFLAGS?=-O2 -pipe
CFLAGS+=-Iinclude -D_POSIX_C_SOURCE=200809L -std=c11 -Wall -Wextra -Wpedantic
LDFLAGS?=
SRC=src/main.c src/integrity_db.c src/integrity_signature.c src/integrity_baseline.c src/integrity_scan.c src/integrity_compare.c src/integrity_profile.c src/audit_engine.c src/vulnerability_inventory.c src/vulnerability_vuxml.c src/vulnerability_pkg.c src/pf/pf_rules.c src/resource_limits.c src/core.c src/rc_dependencies.c src/rc_dependencies_scan.c src/ipc.c src/readonly_ipc.c src/feed_admin_ipc.c src/config.c src/logger.c src/storage.c src/path_security.c src/address_manager.c src/pf/pf.c src/ssh/ssh.c src/ssh/ssh_parser.c src/ssh/ssh_detection.c src/ssh/ssh_blocking.c src/net_capture.c src/net_packet.c src/network_context.c src/network_ipv6_udp_scan.c src/arp_gateway.c src/notify_publisher.c src/provider_secrets.c src/abuseipdb_client.c src/abuseipdb_worker.c src/spamhaus_dqs_client.c src/spamhaus_dqs_worker.c src/spamcop_client.c src/spamcop_worker.c src/dronebl_client.c src/dronebl_worker.c src/psbl_client.c src/psbl_worker.c src/uceprotect_client.c src/uceprotect_worker.c src/tor_exit_client.c src/tor_directory.c src/tor_directory_download.c src/tor_directory_cache.c src/tor_directory_runtime.c src/ip_reputation.c src/ip_reputation_history.c src/ip_reputation_scheduler.c src/ip_reputation_pending.c src/ip_reputation_discovery.c src/abuseipdb_parse.c src/ip_reputation_feed.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed_snapshot.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_approval_transition.c src/ip_reputation_feed_download.c src/ip_reputation_feed_validate.c src/ip_reputation_feed_ingest.c src/ip_reputation_feed_store.c src/ip_reputation_feed_trie.c src/ip_reputation_feed_batch.c src/ip_reputation_feed_scheduler.c src/ip_reputation_feed_cycle.c src/ip_reputation_feed_cycle_state.c src/ip_reputation_feed_cycle_store.c src/ip_reputation_feed_approval_codec.c src/ip_reputation_feed_approval_store.c src/ip_reputation_feed_approval_audit.c src/ip_reputation_feed_recovery.c
OBJ=$(SRC:.c=.o)

# Shared daemon sources for lifecycle and STATUS integration tests.
CORE_TEST_SRC=src/psbl_client.c src/psbl_worker.c src/uceprotect_client.c src/uceprotect_worker.c src/path_security.c src/audit_engine.c src/vulnerability_inventory.c src/pf/pf_rules.c src/integrity_signature.c src/integrity_baseline.c src/integrity_profile.c src/integrity_scan.c src/integrity_db.c src/integrity_compare.c src/core.c src/rc_dependencies.c src/rc_dependencies_scan.c src/ipc.c src/readonly_ipc.c src/feed_admin_ipc.c src/config.c src/logger.c src/storage.c src/address_manager.c src/pf/pf.c src/ssh/ssh.c src/ssh/ssh_parser.c src/ssh/ssh_detection.c src/ssh/ssh_blocking.c src/net_capture.c src/net_packet.c src/network_context.c src/network_ipv6_udp_scan.c src/arp_gateway.c src/notify_publisher.c src/provider_secrets.c src/abuseipdb_client.c src/abuseipdb_worker.c src/spamhaus_dqs_client.c src/spamhaus_dqs_worker.c src/spamcop_client.c src/spamcop_worker.c src/dronebl_client.c src/dronebl_worker.c src/tor_directory.c src/tor_directory_download.c src/tor_directory_cache.c src/tor_directory_runtime.c src/ip_reputation.c src/ip_reputation_history.c src/ip_reputation_scheduler.c src/ip_reputation_pending.c src/ip_reputation_discovery.c src/abuseipdb_parse.c src/ip_reputation_feed.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed_snapshot.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_approval_transition.c src/ip_reputation_feed_download.c src/ip_reputation_feed_validate.c src/ip_reputation_feed_ingest.c src/ip_reputation_feed_store.c src/ip_reputation_feed_trie.c src/ip_reputation_feed_batch.c src/ip_reputation_feed_scheduler.c src/ip_reputation_feed_cycle.c src/ip_reputation_feed_cycle_state.c src/ip_reputation_feed_cycle_store.c src/ip_reputation_feed_approval_codec.c src/ip_reputation_feed_approval_store.c src/ip_reputation_feed_approval_audit.c src/ip_reputation_feed_recovery.c

all: airbotz airbotz-integrity-sign

# Optional Qt 6 dashboard executable; excluded from the default build/test. The test target includes activity-helper tests that require Qt6Core.
# The daemon's POSIX feature-test macro is intentionally not propagated to Qt:
# FreeBSD libc++ expects BSD-visible declarations such as isascii().
tests/test_jail_activity: tests/test_jail_activity.cpp src/gui/jail_activity.h
	$(CXX) $(CXXFLAGS) -U_POSIX_C_SOURCE -std=c++17 -fPIC -Isrc/gui `pkg-config --cflags Qt6Core` -o $@ tests/test_jail_activity.cpp `pkg-config --libs Qt6Core`

test-jail-activity: tests/test_jail_activity
	./tests/test_jail_activity

tests/test_service_activity: tests/test_service_activity.cpp src/gui/service_activity.h
	$(CXX) $(CXXFLAGS) -U_POSIX_C_SOURCE -std=c++17 -fPIC -Isrc/gui `pkg-config --cflags Qt6Core` -o $@ tests/test_service_activity.cpp `pkg-config --libs Qt6Core`

tests/test_rc_dependencies: tests/test_rc_dependencies.c src/rc_dependencies.c include/rc_dependencies.h
	$(CC) $(CFLAGS) -o $@ tests/test_rc_dependencies.c src/rc_dependencies.c

tests/test_rc_dependencies_scan: tests/test_rc_dependencies_scan.c src/rc_dependencies_scan.c src/rc_dependencies.c include/rc_dependencies_scan.h include/rc_dependencies.h
	$(CC) $(CFLAGS) -o $@ tests/test_rc_dependencies_scan.c src/rc_dependencies_scan.c src/rc_dependencies.c

test-rc-dependencies: tests/test_rc_dependencies
	./tests/test_rc_dependencies

test-rc-dependencies-scan: tests/test_rc_dependencies_scan
	./tests/test_rc_dependencies_scan

test-service-activity: tests/test_service_activity
	./tests/test_service_activity

gui:
	@pkg-config --exists Qt6Widgets Qt6Network || { echo "Qt 6 Widgets/Network development files not found (pkg-config Qt6Widgets Qt6Network)" >&2; exit 1; }
	$(CXX) $(CXXFLAGS) -U_POSIX_C_SOURCE -std=c++17 -fPIC `pkg-config --cflags Qt6Widgets Qt6Network` -o airbotz-dashboard src/gui/airbotz_ui.cpp `pkg-config --libs Qt6Widgets Qt6Network`

# Offline Ed25519 detached signatures for exported integrity manifests.
airbotz-integrity-sign: tools/airbotz-integrity-sign.c
	$(CC) $(CFLAGS) -o $@ tools/airbotz-integrity-sign.c -lcrypto

tests/test_integrity_signature_verify: tests/test_integrity_signature_verify.c src/integrity_signature.c src/path_security.c include/integrity_signature.h include/path_security.h
	$(CC) $(CFLAGS) -o $@ tests/test_integrity_signature_verify.c src/integrity_signature.c src/path_security.c -lcrypto

test-integrity-sign: airbotz-integrity-sign tests/test_integrity_signature_verify
	sh tests/test_integrity_signature.sh ./airbotz-integrity-sign ./tests/test_integrity_signature_verify

tests/test_integrity_audit_signature: tests/test_integrity_audit_signature.c src/audit_engine.c src/vulnerability_inventory.c src/pf/pf_rules.c src/integrity_signature.c src/path_security.c src/integrity_baseline.c src/integrity_profile.c src/integrity_scan.c src/integrity_db.c src/integrity_compare.c include/audit_engine.h include/path_security.h include/vulnerability_inventory.h
	$(CC) $(CFLAGS) -o $@ tests/test_integrity_audit_signature.c src/audit_engine.c src/vulnerability_inventory.c src/pf/pf_rules.c src/integrity_signature.c src/path_security.c src/integrity_baseline.c src/integrity_profile.c src/integrity_scan.c src/integrity_db.c src/integrity_compare.c -lcrypto -lutil -lkvm

test-integrity-audit-signature: airbotz-integrity-sign tests/test_integrity_audit_signature
	sh tests/test_integrity_audit_signature.sh ./airbotz-integrity-sign ./tests/test_integrity_audit_signature

airbotz: $(OBJ)
	$(CC) $(LDFLAGS) -pthread -o $@ $(OBJ) -lcrypto -lutil -lkvm `pkg-config --libs libcurl`

# libcurl headers are supplied by pkg-config on FreeBSD.
src/abuseipdb_client.o: src/abuseipdb_client.c include/abuseipdb_client.h include/provider_secrets.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -MMD -MP -MF src/abuseipdb_client.d -MT $@ -c $< -o $@

src/tor_directory_download.o: src/tor_directory_download.c include/tor_directory_download.h include/tor_directory.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -MMD -MP -MF src/tor_directory_download.d -MT $@ -c $< -o $@

src/ip_reputation_feed_download.o: src/ip_reputation_feed_download.c include/ip_reputation_feed_download.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -MMD -MP -MF src/ip_reputation_feed_download.d -MT $@ -c $< -o $@

.c.o:
	$(CC) $(CFLAGS) -MMD -MP -MF ${.TARGET:R}.d -MT ${.TARGET} -c $< -o $@

tests/test_notify_publisher: tests/test_notify_publisher.c src/notify_publisher.c include/notify_publisher.h
	$(CC) $(CFLAGS) -o $@ tests/test_notify_publisher.c src/notify_publisher.c

tests/test_notify_integration: tests/test_notify_integration.c src/notify_publisher.c include/notify_publisher.h
	$(CC) $(CFLAGS) -o $@ tests/test_notify_integration.c src/notify_publisher.c

test-notify-integration: tests/test_notify_integration
	sh tests/test_notify_integration.sh


tests/test_cleanup_identity: tests/test_cleanup_identity.c include/cleanup_identity.h include/cleanup_quarantine.h
	$(CC) $(CFLAGS) -D__BSD_VISIBLE=1 -o $@ tests/test_cleanup_identity.c

tests/test_cleanup_deadline: tests/test_cleanup_deadline.c include/cleanup_deadline.h
	$(CC) $(CFLAGS) -o $@ tests/test_cleanup_deadline.c
tests/test_audit_worker_snapshot: tests/test_audit_worker_snapshot.c include/audit_worker_snapshot.h
	$(CC) $(CFLAGS) -o $@ tests/test_audit_worker_snapshot.c

tests/test_audit_worker_protocol: tests/test_audit_worker_protocol.c include/audit_worker_protocol.h include/audit_worker_snapshot.h
	$(CC) $(CFLAGS) -o $@ tests/test_audit_worker_protocol.c

tests/test_ssh: tests/test_ssh.c src/ssh/ssh_parser.c
	$(CC) $(CFLAGS) -o $@ tests/test_ssh.c src/ssh/ssh_parser.c

tests/test_net_packet: tests/test_net_packet.c src/net_packet.c include/net_packet.h include/net_capture.h
	$(CC) $(CFLAGS) -o $@ tests/test_net_packet.c src/net_packet.c -lcrypto

tests/test_network_ipv6_udp_scan: tests/test_network_ipv6_udp_scan.c src/network_ipv6_udp_scan.c include/network_ipv6_udp_scan.h include/net_packet.h
	$(CC) $(CFLAGS) -o $@ tests/test_network_ipv6_udp_scan.c src/network_ipv6_udp_scan.c

tests/test_network_context: tests/test_network_context.c src/network_context.c include/network_context.h
	$(CC) $(CFLAGS) -o $@ tests/test_network_context.c src/network_context.c

tests/test_pf_rules: tests/test_pf_rules.c src/pf/pf_rules.c include/pf_rules.h
	$(CC) $(CFLAGS) -o $@ tests/test_pf_rules.c src/pf/pf_rules.c

tests/test_pf: tests/test_pf.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c
	$(CC) $(CFLAGS) -DAIRBOTZ_PF_TESTING -o $@ tests/test_pf.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c

tests/test_pf_live: tests/test_pf_live.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c
	$(CC) $(CFLAGS) -o $@ tests/test_pf_live.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c

tests/test_ssh_rotation: tests/test_ssh_rotation.c src/ssh/ssh.c src/ssh/ssh_parser.c src/logger.c src/path_security.c
	$(CC) $(CFLAGS) -DAIRBOTZ_SSH_TESTING -o $@ tests/test_ssh_rotation.c src/ssh/ssh.c src/ssh/ssh_parser.c src/logger.c src/path_security.c

tests/test_ssh_blocking: tests/test_ssh_blocking.c src/ssh/ssh_blocking.c src/address_manager.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c
	$(CC) $(CFLAGS) -DAIRBOTZ_STORAGE_TESTING -o $@ tests/test_ssh_blocking.c src/ssh/ssh_blocking.c src/address_manager.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c

tests/test_ssh_detection: tests/test_ssh_detection.c src/ssh/ssh_detection.c src/logger.c src/path_security.c
	$(CC) $(CFLAGS) -o $@ tests/test_ssh_detection.c src/ssh/ssh_detection.c src/logger.c src/path_security.c

tests/bench_ssh_detection: tests/bench_ssh_detection.c src/ssh/ssh_detection.c src/logger.c src/path_security.c
	$(CC) $(CFLAGS) -o $@ tests/bench_ssh_detection.c src/ssh/ssh_detection.c src/logger.c src/path_security.c

bench-ssh-detection: tests/bench_ssh_detection
	./tests/bench_ssh_detection


# Offline, read-only SSH log parser audit; never part of the production binary.
tests/audit_ssh_log: tests/audit_ssh_log.c src/ssh/ssh_parser.c include/ssh_parser.h
	$(CC) $(CFLAGS) -o $@ tests/audit_ssh_log.c src/ssh/ssh_parser.c

test-ssh-log-audit: tests/audit_ssh_log
	sh tests/test_ssh_log_audit.sh ./tests/audit_ssh_log

# Opt-in labelled synthetic scenario evaluation; reports confusion matrices, not a pass/fail gate.
tests/eval_ssh_detection: tests/eval_ssh_detection.c src/ssh/ssh_detection.c src/logger.c src/path_security.c
	$(CC) $(CFLAGS) -o $@ tests/eval_ssh_detection.c src/ssh/ssh_detection.c src/logger.c src/path_security.c

eval-ssh-detection: tests/eval_ssh_detection
	./tests/eval_ssh_detection

tests/test_ip_reputation_history: tests/test_ip_reputation_history.c src/ip_reputation_history.c src/ip_reputation.c src/abuseipdb_parse.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c include/ip_reputation_history.h
	$(CC) $(CFLAGS) -DAIRBOTZ_STORAGE_TESTING -o $@ tests/test_ip_reputation_history.c src/ip_reputation_history.c src/ip_reputation.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c

tests/test_ip_reputation_discovery: tests/test_ip_reputation_discovery.c src/ip_reputation_discovery.c include/ip_reputation_discovery.h
	$(CC) $(CFLAGS) -o $@ tests/test_ip_reputation_discovery.c src/ip_reputation_discovery.c

tests/test_ip_reputation_pending: tests/test_ip_reputation_pending.c src/ip_reputation_pending.c src/ip_reputation.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c include/ip_reputation_pending.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -o $@ tests/test_ip_reputation_pending.c src/ip_reputation_pending.c src/ip_reputation.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c `pkg-config --libs libcurl`

tests/test_ip_reputation_feed_batch: tests/test_ip_reputation_feed_batch.c src/ip_reputation_feed_batch.c src/ip_reputation_feed_scheduler.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed.c include/ip_reputation_feed_batch.h
	$(CC) $(CFLAGS) -o $@ tests/test_ip_reputation_feed_batch.c src/ip_reputation_feed_batch.c src/ip_reputation_feed_scheduler.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed.c

tests/test_ip_reputation_feed_cycle: tests/test_ip_reputation_feed_cycle.c src/ip_reputation_feed_cycle.c src/ip_reputation_feed_batch.c src/ip_reputation_feed_scheduler.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed.c include/ip_reputation_feed_cycle.h
	$(CC) $(CFLAGS) -o $@ tests/test_ip_reputation_feed_cycle.c src/ip_reputation_feed_cycle.c src/ip_reputation_feed_batch.c src/ip_reputation_feed_scheduler.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed.c

tests/test_ip_reputation_feed_cycle_state: tests/test_ip_reputation_feed_cycle_state.c src/ip_reputation_feed_cycle_state.c src/ip_reputation_feed_cycle.c src/ip_reputation_feed_batch.c src/ip_reputation_feed_scheduler.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed.c include/ip_reputation_feed_cycle_state.h
	$(CC) $(CFLAGS) -o $@ tests/test_ip_reputation_feed_cycle_state.c src/ip_reputation_feed_cycle_state.c src/ip_reputation_feed_cycle.c src/ip_reputation_feed_batch.c src/ip_reputation_feed_scheduler.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed.c

tests/test_ip_reputation_feed_cycle_store: tests/test_ip_reputation_feed_cycle_store.c src/ip_reputation_feed_cycle_store.c src/ip_reputation_feed_cycle_state.c src/ip_reputation_feed_cycle.c src/ip_reputation_feed_batch.c src/ip_reputation_feed_scheduler.c src/ip_reputation_feed_approval_store.c src/ip_reputation_feed_approval_codec.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed_store.c src/ip_reputation_feed_trie.c src/ip_reputation_feed_ingest.c src/ip_reputation_feed_download.c src/ip_reputation_feed_validate.c src/ip_reputation_feed_snapshot.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c include/ip_reputation_feed_cycle_store.h include/ip_reputation_feed_store.h include/ip_reputation_feed_ingest.h include/ip_reputation_feed_approval_store.h include/storage.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -pthread -DAIRBOTZ_STORAGE_TESTING -o $@ tests/test_ip_reputation_feed_cycle_store.c src/ip_reputation_feed_cycle_store.c src/ip_reputation_feed_cycle_state.c src/ip_reputation_feed_cycle.c src/ip_reputation_feed_batch.c src/ip_reputation_feed_scheduler.c src/ip_reputation_feed_approval_store.c src/ip_reputation_feed_approval_codec.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed_store.c src/ip_reputation_feed_trie.c src/ip_reputation_feed_ingest.c src/ip_reputation_feed_download.c src/ip_reputation_feed_validate.c src/ip_reputation_feed_snapshot.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c -lcrypto `pkg-config --libs libcurl`

tests/test_ip_reputation_feed_recovery: tests/test_ip_reputation_feed_recovery.c src/ip_reputation_feed_recovery.c src/ip_reputation_feed_cycle_store.c src/ip_reputation_feed_cycle_state.c src/ip_reputation_feed_cycle.c src/ip_reputation_feed_batch.c src/ip_reputation_feed_scheduler.c src/ip_reputation_feed_approval_store.c src/ip_reputation_feed_approval_codec.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed_store.c src/ip_reputation_feed_trie.c src/ip_reputation_feed_ingest.c src/ip_reputation_feed_download.c src/ip_reputation_feed_validate.c src/ip_reputation_feed_snapshot.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c include/ip_reputation_feed_recovery.h include/ip_reputation_feed_cycle_store.h include/ip_reputation_feed_store.h include/ip_reputation_feed_ingest.h include/ip_reputation_feed_approval_store.h include/storage.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -pthread -DAIRBOTZ_STORAGE_TESTING -o $@ tests/test_ip_reputation_feed_recovery.c src/ip_reputation_feed_recovery.c src/ip_reputation_feed_cycle_store.c src/ip_reputation_feed_cycle_state.c src/ip_reputation_feed_cycle.c src/ip_reputation_feed_batch.c src/ip_reputation_feed_scheduler.c src/ip_reputation_feed_approval_store.c src/ip_reputation_feed_approval_codec.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed_store.c src/ip_reputation_feed_trie.c src/ip_reputation_feed_ingest.c src/ip_reputation_feed_download.c src/ip_reputation_feed_validate.c src/ip_reputation_feed_snapshot.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c -lcrypto `pkg-config --libs libcurl`

tests/test_ip_reputation_feed_scheduler: tests/test_ip_reputation_feed_scheduler.c src/ip_reputation_feed_scheduler.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed.c include/ip_reputation_feed_scheduler.h
	$(CC) $(CFLAGS) -o $@ tests/test_ip_reputation_feed_scheduler.c src/ip_reputation_feed_scheduler.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed.c

tests/test_ip_reputation_scheduler: tests/test_ip_reputation_scheduler.c src/ip_reputation_scheduler.c src/ip_reputation_history.c src/ip_reputation.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c include/ip_reputation_scheduler.h
	$(CC) $(CFLAGS) -DAIRBOTZ_STORAGE_TESTING -o $@ tests/test_ip_reputation_scheduler.c src/ip_reputation_scheduler.c src/ip_reputation_history.c src/ip_reputation.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c

tests/test_storage: tests/test_storage.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c
	$(CC) $(CFLAGS) -DAIRBOTZ_STORAGE_TESTING -o $@ tests/test_storage.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c

tests/test_address_manager: tests/test_address_manager.c src/address_manager.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c
	$(CC) $(CFLAGS) -DAIRBOTZ_STORAGE_TESTING -o $@ tests/test_address_manager.c src/address_manager.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c

# Owner-only provider API credential storage and validation.
tests/test_abuseipdb_parse: tests/test_abuseipdb_parse.c src/abuseipdb_parse.c include/abuseipdb_parse.h
	$(CC) $(CFLAGS) -o $@ tests/test_abuseipdb_parse.c src/abuseipdb_parse.c

tests/test_abuseipdb_client: tests/test_abuseipdb_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c include/abuseipdb_client.h include/provider_secrets.h include/path_security.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -o $@ tests/test_abuseipdb_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c `pkg-config --libs libcurl`

tests/test_provider_secrets: tests/test_provider_secrets.c src/provider_secrets.c src/path_security.c include/provider_secrets.h include/path_security.h
	$(CC) $(CFLAGS) -o $@ tests/test_provider_secrets.c src/provider_secrets.c src/path_security.c

tests/test_spamhaus_dqs_client: tests/test_spamhaus_dqs_client.c src/spamhaus_dqs_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c include/spamhaus_dqs_client.h include/abuseipdb_client.h include/provider_secrets.h include/path_security.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -o $@ tests/test_spamhaus_dqs_client.c src/spamhaus_dqs_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c `pkg-config --libs libcurl`

tests/test_spamhaus_dqs_worker: tests/test_spamhaus_dqs_worker.c src/spamhaus_dqs_worker.c src/spamhaus_dqs_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c include/spamhaus_dqs_worker.h include/spamhaus_dqs_client.h include/abuseipdb_client.h include/provider_secrets.h include/path_security.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -pthread -o $@ tests/test_spamhaus_dqs_worker.c src/spamhaus_dqs_worker.c src/spamhaus_dqs_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c `pkg-config --libs libcurl`

tests/test_spamcop_client: tests/test_spamcop_client.c src/spamcop_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c include/spamcop_client.h include/abuseipdb_client.h include/provider_secrets.h include/path_security.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -o $@ tests/test_spamcop_client.c src/spamcop_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c `pkg-config --libs libcurl`

tests/test_dronebl_client: tests/test_dronebl_client.c src/dronebl_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c include/dronebl_client.h include/abuseipdb_client.h include/provider_secrets.h include/path_security.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -o $@ tests/test_dronebl_client.c src/dronebl_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c `pkg-config --libs libcurl`

tests/test_psbl_client: tests/test_psbl_client.c src/psbl_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c include/psbl_client.h include/abuseipdb_client.h include/provider_secrets.h include/path_security.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -o $@ tests/test_psbl_client.c src/psbl_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c `pkg-config --libs libcurl`

tests/test_psbl_worker: tests/test_psbl_worker.c src/psbl_worker.c src/psbl_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c include/psbl_worker.h include/psbl_client.h include/abuseipdb_client.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -pthread -o $@ tests/test_psbl_worker.c src/psbl_worker.c src/psbl_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c `pkg-config --libs libcurl`

tests/test_uceprotect_client: tests/test_uceprotect_client.c src/uceprotect_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c include/uceprotect_client.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -o $@ tests/test_uceprotect_client.c src/uceprotect_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c `pkg-config --libs libcurl`

tests/test_tor_exit_client: tests/test_tor_exit_client.c src/tor_exit_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c include/tor_exit_client.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -o $@ tests/test_tor_exit_client.c src/tor_exit_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c `pkg-config --libs libcurl`

tests/test_tor_directory_cache: tests/test_tor_directory_cache.c src/tor_directory_cache.c src/tor_directory.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c include/tor_directory_cache.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -o $@ tests/test_tor_directory_cache.c src/tor_directory_cache.c src/tor_directory.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c -lcrypto `pkg-config --libs libcurl`

tests/test_tor_directory_download: tests/test_tor_directory_download.c src/tor_directory_download.c src/tor_directory.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c include/tor_directory_download.h include/tor_directory.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -o $@ tests/test_tor_directory_download.c src/tor_directory_download.c src/tor_directory.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c `pkg-config --libs libcurl`

tests/test_tor_directory: tests/test_tor_directory.c src/tor_directory.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c include/tor_directory.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -o $@ tests/test_tor_directory.c src/tor_directory.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c `pkg-config --libs libcurl`

tests/test_uceprotect_worker: tests/test_uceprotect_worker.c src/uceprotect_worker.c src/uceprotect_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c include/uceprotect_worker.h include/uceprotect_client.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -pthread -o $@ tests/test_uceprotect_worker.c src/uceprotect_worker.c src/uceprotect_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c `pkg-config --libs libcurl`

tests/test_ip_reputation: tests/test_ip_reputation.c src/ip_reputation.c include/ip_reputation.h
	$(CC) $(CFLAGS) -o $@ tests/test_ip_reputation.c src/ip_reputation.c

tests/test_ip_reputation_feed: tests/test_ip_reputation_feed.c src/ip_reputation_feed.c include/ip_reputation_feed.h
	$(CC) $(CFLAGS) -o $@ tests/test_ip_reputation_feed.c src/ip_reputation_feed.c

tests/test_ip_reputation_feed_metadata: tests/test_ip_reputation_feed_metadata.c src/ip_reputation_feed_metadata.c include/ip_reputation_feed_metadata.h include/ip_reputation_feed.h
	$(CC) $(CFLAGS) -o $@ tests/test_ip_reputation_feed_metadata.c src/ip_reputation_feed_metadata.c

tests/test_ip_reputation_feed_snapshot: tests/test_ip_reputation_feed_snapshot.c src/ip_reputation_feed_snapshot.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c include/ip_reputation_feed_snapshot.h include/storage.h
	$(CC) $(CFLAGS) -o $@ tests/test_ip_reputation_feed_snapshot.c src/ip_reputation_feed_snapshot.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c -lcrypto

tests/test_ip_reputation_feed_catalog: tests/test_ip_reputation_feed_catalog.c src/ip_reputation_feed_catalog.c include/ip_reputation_feed_catalog.h
	$(CC) $(CFLAGS) -o $@ tests/test_ip_reputation_feed_catalog.c src/ip_reputation_feed_catalog.c

tests/test_ip_reputation_feed_approval: tests/test_ip_reputation_feed_approval.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c include/ip_reputation_feed_approval.h
	$(CC) $(CFLAGS) -o $@ tests/test_ip_reputation_feed_approval.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c

tests/test_ip_reputation_feed_approval_transition: tests/test_ip_reputation_feed_approval_transition.c src/ip_reputation_feed_approval_transition.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c include/ip_reputation_feed_approval_transition.h
	$(CC) $(CFLAGS) -o $@ tests/test_ip_reputation_feed_approval_transition.c src/ip_reputation_feed_approval_transition.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c

tests/test_ip_reputation_feed_approval_audit: tests/test_ip_reputation_feed_approval_audit.c src/ip_reputation_feed_approval_audit.c src/logger.c src/path_security.c include/ip_reputation_feed_approval_audit.h
	$(CC) $(CFLAGS) -o $@ tests/test_ip_reputation_feed_approval_audit.c src/ip_reputation_feed_approval_audit.c src/logger.c src/path_security.c

tests/test_ip_reputation_feed_approval_codec: tests/test_ip_reputation_feed_approval_codec.c src/ip_reputation_feed_approval_codec.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c include/ip_reputation_feed_approval_codec.h
	$(CC) $(CFLAGS) -o $@ tests/test_ip_reputation_feed_approval_codec.c src/ip_reputation_feed_approval_codec.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c

tests/test_ip_reputation_feed_approval_store: tests/test_ip_reputation_feed_approval_store.c src/ip_reputation_feed_approval_store.c src/ip_reputation_feed_approval_codec.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c include/ip_reputation_feed_approval_store.h
	$(CC) $(CFLAGS) -DAIRBOTZ_STORAGE_TESTING -o $@ tests/test_ip_reputation_feed_approval_store.c src/ip_reputation_feed_approval_store.c src/ip_reputation_feed_approval_codec.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c

tests/test_ip_reputation_feed_download: tests/test_ip_reputation_feed_download.c src/ip_reputation_feed_download.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c include/ip_reputation_feed_download.h
	$(CC) $(CFLAGS) -DAIRBOTZ_FEED_DOWNLOAD_TESTING `pkg-config --cflags libcurl` -pthread -o $@ tests/test_ip_reputation_feed_download.c src/ip_reputation_feed_download.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c `pkg-config --libs libcurl`

tests/test_ip_reputation_feed_validate: tests/test_ip_reputation_feed_validate.c src/ip_reputation_feed_validate.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed.c include/ip_reputation_feed_validate.h
	$(CC) $(CFLAGS) -o $@ tests/test_ip_reputation_feed_validate.c src/ip_reputation_feed_validate.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed.c -lcrypto

tests/test_ip_reputation_feed_ingest: tests/test_ip_reputation_feed_ingest.c src/ip_reputation_feed_ingest.c src/ip_reputation_feed_download.c src/ip_reputation_feed_validate.c src/ip_reputation_feed_snapshot.c src/ip_reputation_feed_scheduler.c src/ip_reputation_feed_cycle_store.c src/ip_reputation_feed_cycle_state.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -pthread -DAIRBOTZ_STORAGE_TESTING -o $@ tests/test_ip_reputation_feed_ingest.c src/ip_reputation_feed_ingest.c src/ip_reputation_feed_download.c src/ip_reputation_feed_validate.c src/ip_reputation_feed_snapshot.c src/ip_reputation_feed_scheduler.c src/ip_reputation_feed_cycle_store.c src/ip_reputation_feed_cycle_state.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c -lcrypto `pkg-config --libs libcurl`

tests/test_ip_reputation_feed_acquire: tests/test_ip_reputation_feed_acquire.c src/ip_reputation_feed_recovery.c src/ip_reputation_feed_cycle_store.c src/ip_reputation_feed_cycle_state.c src/ip_reputation_feed_cycle.c src/ip_reputation_feed_batch.c src/ip_reputation_feed_scheduler.c src/ip_reputation_feed_approval_store.c src/ip_reputation_feed_approval_codec.c src/ip_reputation_feed_store.c src/ip_reputation_feed_trie.c src/ip_reputation_feed_ingest.c src/ip_reputation_feed_download.c src/ip_reputation_feed_validate.c src/ip_reputation_feed_snapshot.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -DAIRBOTZ_FEED_DOWNLOAD_TESTING -pthread -DAIRBOTZ_STORAGE_TESTING -o $@ tests/test_ip_reputation_feed_acquire.c src/ip_reputation_feed_recovery.c src/ip_reputation_feed_cycle_store.c src/ip_reputation_feed_cycle_state.c src/ip_reputation_feed_cycle.c src/ip_reputation_feed_batch.c src/ip_reputation_feed_scheduler.c src/ip_reputation_feed_approval_store.c src/ip_reputation_feed_approval_codec.c src/ip_reputation_feed_store.c src/ip_reputation_feed_trie.c src/ip_reputation_feed_ingest.c src/ip_reputation_feed_download.c src/ip_reputation_feed_validate.c src/ip_reputation_feed_snapshot.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c -lcrypto `pkg-config --libs libcurl`

tests/test_ip_reputation_feed_trie: tests/test_ip_reputation_feed_trie.c src/ip_reputation_feed_trie.c include/ip_reputation_feed_trie.h include/ip_reputation_feed.h
	$(CC) $(CFLAGS) -o $@ tests/test_ip_reputation_feed_trie.c src/ip_reputation_feed_trie.c

tests/test_ip_reputation_feed_aggregate: tests/test_ip_reputation_feed_aggregate.c src/ip_reputation_feed_aggregate.c src/ip_reputation.c src/ip_reputation_feed_store.c src/ip_reputation_feed_trie.c src/ip_reputation_feed_ingest.c src/ip_reputation_feed_download.c src/ip_reputation_feed_validate.c src/ip_reputation_feed_snapshot.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -pthread -o $@ tests/test_ip_reputation_feed_aggregate.c src/ip_reputation_feed_aggregate.c src/ip_reputation.c src/ip_reputation_feed_store.c src/ip_reputation_feed_trie.c src/ip_reputation_feed_ingest.c src/ip_reputation_feed_download.c src/ip_reputation_feed_validate.c src/ip_reputation_feed_snapshot.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c -lcrypto `pkg-config --libs libcurl`

tests/test_ip_reputation_feed_store_memory: tests/test_ip_reputation_feed_store_memory.c src/ip_reputation_feed_store.c src/ip_reputation_feed_trie.c src/ip_reputation_feed_ingest.c src/ip_reputation_feed_download.c src/ip_reputation_feed_validate.c src/ip_reputation_feed_snapshot.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -pthread -o $@ tests/test_ip_reputation_feed_store_memory.c src/ip_reputation_feed_store.c src/ip_reputation_feed_trie.c src/ip_reputation_feed_ingest.c src/ip_reputation_feed_download.c src/ip_reputation_feed_validate.c src/ip_reputation_feed_snapshot.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/ip_reputation_feed.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c -lcrypto `pkg-config --libs libcurl`

tests/test_ip_reputation_feed_snapshot_store: tests/test_ip_reputation_feed_snapshot_store.c src/ip_reputation_feed_snapshot.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c include/ip_reputation_feed_snapshot.h include/storage.h
	$(CC) $(CFLAGS) -DAIRBOTZ_STORAGE_TESTING -o $@ tests/test_ip_reputation_feed_snapshot_store.c src/ip_reputation_feed_snapshot.c src/ip_reputation_feed_metadata.c src/ip_reputation_feed.c src/ip_reputation_feed_approval.c src/ip_reputation_feed_catalog.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c -lcrypto

tests/test_ip_reputation_feed_store: tests/test_ip_reputation_feed_store.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c include/storage.h
	$(CC) $(CFLAGS) -DAIRBOTZ_STORAGE_TESTING -o $@ tests/test_ip_reputation_feed_store.c src/storage.c src/pf/pf.c src/pf/pf_rules.c src/logger.c src/path_security.c

tests/test_spamcop_worker: tests/test_spamcop_worker.c src/spamcop_worker.c src/spamcop_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c include/spamcop_worker.h include/spamcop_client.h include/abuseipdb_client.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -pthread -o $@ tests/test_spamcop_worker.c src/spamcop_worker.c src/spamcop_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c `pkg-config --libs libcurl`

tests/test_dronebl_worker: tests/test_dronebl_worker.c src/dronebl_worker.c src/dronebl_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c include/dronebl_worker.h include/dronebl_client.h include/abuseipdb_client.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -pthread -o $@ tests/test_dronebl_worker.c src/dronebl_worker.c src/dronebl_client.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c `pkg-config --libs libcurl`

tests/test_abuseipdb_worker: tests/test_abuseipdb_worker.c src/abuseipdb_worker.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c include/abuseipdb_worker.h include/abuseipdb_client.h include/provider_secrets.h include/path_security.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -pthread -o $@ tests/test_abuseipdb_worker.c src/abuseipdb_worker.c src/abuseipdb_client.c src/provider_secrets.c src/path_security.c `pkg-config --libs libcurl`


tests/test_readonly_ipc: tests/test_readonly_ipc.c src/readonly_ipc.c include/readonly_ipc.h
	$(CC) $(CFLAGS) -pthread -o $@ tests/test_readonly_ipc.c src/readonly_ipc.c

test-readonly-ipc: tests/test_readonly_ipc
	./tests/test_readonly_ipc

tests/test_feed_admin_ipc: tests/test_feed_admin_ipc.c src/feed_admin_ipc.c include/feed_admin_ipc.h
	$(CC) $(CFLAGS) -o $@ tests/test_feed_admin_ipc.c src/feed_admin_ipc.c

test-feed-admin-ipc: tests/test_feed_admin_ipc
	./tests/test_feed_admin_ipc

tests/test_ipc: tests/test_ipc.c src/ipc.c
	$(CC) $(CFLAGS) -DAIRBOTZ_IPC_TESTING -o $@ tests/test_ipc.c src/ipc.c

tests/test_config: tests/test_config.c src/config.c src/path_security.c include/config.h include/path_security.h
	$(CC) $(CFLAGS) -o $@ tests/test_config.c src/config.c src/path_security.c

tests/test_logger: tests/test_logger.c src/logger.c src/path_security.c include/logger.h include/path_security.h
	$(CC) $(CFLAGS) -o $@ tests/test_logger.c src/logger.c src/path_security.c

tests/test_core_lifecycle: tests/test_core_lifecycle.c $(CORE_TEST_SRC) include/core.h include/audit_worker_protocol.h include/audit_worker_snapshot.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -DAIRBOTZ_AUDIT_WORKER_TESTING -DAIRBOTZ_NOTIFICATION_TESTING -o $@ tests/test_core_lifecycle.c $(CORE_TEST_SRC) -lcrypto -lutil -lkvm -pthread `pkg-config --libs libcurl`

tests/test_integrity_db: tests/test_integrity_db.c src/integrity_db.c include/integrity_db.h
	$(CC) $(CFLAGS) -o $@ tests/test_integrity_db.c src/integrity_db.c -lcrypto

tests/test_integrity_baseline: tests/test_integrity_baseline.c src/integrity_baseline.c src/integrity_profile.c src/integrity_scan.c src/integrity_db.c src/integrity_compare.c
	$(CC) $(CFLAGS) -o $@ tests/test_integrity_baseline.c src/integrity_baseline.c src/integrity_profile.c src/integrity_scan.c src/integrity_db.c src/integrity_compare.c -lcrypto

tests/test_integrity_scan: tests/test_integrity_scan.c src/integrity_scan.c src/integrity_db.c include/integrity_scan.h include/integrity_db.h
	$(CC) $(CFLAGS) -o $@ tests/test_integrity_scan.c src/integrity_scan.c src/integrity_db.c -lcrypto

tests/test_integrity_compare: tests/test_integrity_compare.c src/integrity_compare.c include/integrity_compare.h include/integrity_db.h
	$(CC) $(CFLAGS) -o $@ tests/test_integrity_compare.c src/integrity_compare.c

tests/test_integrity_profile: tests/test_integrity_profile.c src/integrity_profile.c src/integrity_scan.c src/integrity_db.c src/integrity_compare.c
	$(CC) $(CFLAGS) -o $@ tests/test_integrity_profile.c src/integrity_profile.c src/integrity_scan.c src/integrity_db.c src/integrity_compare.c -lcrypto

tests/test_audit_engine: tests/test_audit_engine.c src/audit_engine.c src/vulnerability_inventory.c src/pf/pf_rules.c src/integrity_signature.c src/path_security.c src/integrity_baseline.c src/integrity_profile.c src/integrity_scan.c src/integrity_db.c src/integrity_compare.c include/audit_engine.h include/path_security.h
	$(CC) $(CFLAGS) -DAUDIT_ENGINE_TESTING -o $@ tests/test_audit_engine.c src/audit_engine.c src/vulnerability_inventory.c src/pf/pf_rules.c src/integrity_signature.c src/path_security.c src/integrity_baseline.c src/integrity_profile.c src/integrity_scan.c src/integrity_db.c src/integrity_compare.c -lcrypto -lutil -lkvm

tests/test_vulnerability_inventory: tests/test_vulnerability_inventory.c src/vulnerability_inventory.c include/vulnerability_inventory.h
	$(CC) $(CFLAGS) -o $@ tests/test_vulnerability_inventory.c src/vulnerability_inventory.c

tests/test_vulnerability_vuxml: tests/test_vulnerability_vuxml.c src/vulnerability_vuxml.c src/vulnerability_inventory.c include/vulnerability_inventory.h
	$(CC) $(CFLAGS) -o $@ tests/test_vulnerability_vuxml.c src/vulnerability_vuxml.c src/vulnerability_inventory.c

tests/test_status: tests/test_status.c $(CORE_TEST_SRC) include/core.h include/audit_worker_protocol.h include/audit_worker_snapshot.h
	$(CC) $(CFLAGS) `pkg-config --cflags libcurl` -DAIRBOTZ_PF_TESTING -o $@ tests/test_status.c $(CORE_TEST_SRC) -lcrypto -lutil -lkvm -pthread `pkg-config --libs libcurl`

# Optional Clang/libFuzzer target; never part of the production build.
FUZZ_CC?=clang
FUZZ_CFLAGS?=-O1 -g -Iinclude -D_POSIX_C_SOURCE=200809L -std=c11 -Wall -Wextra -Wpedantic -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer

tests/fuzz_ssh_parser: tests/fuzz_ssh_parser.c src/ssh/ssh_parser.c include/ssh_parser.h
	$(FUZZ_CC) $(FUZZ_CFLAGS) -o $@ tests/fuzz_ssh_parser.c src/ssh/ssh_parser.c

# Copy immutable checked-in seeds to a disposable directory so libFuzzer
# cannot add generated corpus entries to the source tree.
fuzz-ssh: tests/fuzz_ssh_parser
	@set -eu; corpus=$$(mktemp -d /tmp/airbotz-fuzz.XXXXXX); \
	trap 'rm -rf "$$corpus"' EXIT; \
	cp tests/fuzz_ssh_corpus/* "$$corpus"/; \
	./tests/fuzz_ssh_parser -max_len=4096 -max_total_time=60 \
	    -artifact_prefix="$$corpus/" "$$corpus"

clean:
	rm -f $(OBJ) $(DEP) airbotz airbotz-dashboard airbotz-integrity-sign tests/test_cleanup_identity tests/test_cleanup_deadline tests/test_audit_worker_snapshot tests/test_audit_worker_protocol tests/test_ssh tests/test_net_packet tests/test_network_ipv6_udp_scan tests/test_network_context tests/test_pf_rules tests/test_pf tests/test_pf_live tests/test_ssh_rotation tests/test_ssh_detection tests/test_ssh_blocking tests/bench_ssh_detection tests/test_storage tests/test_ip_reputation_history tests/test_ip_reputation_scheduler tests/test_ip_reputation_pending tests/test_ip_reputation tests/test_ip_reputation_feed tests/test_ip_reputation_feed_metadata tests/test_ip_reputation_feed_snapshot tests/test_ip_reputation_feed_catalog tests/test_ip_reputation_feed_approval tests/test_ip_reputation_feed_approval_transition tests/test_ip_reputation_feed_approval_audit tests/test_ip_reputation_feed_approval_codec tests/test_ip_reputation_feed_approval_store tests/test_ip_reputation_feed_scheduler tests/test_ip_reputation_feed_batch tests/test_ip_reputation_feed_cycle tests/test_ip_reputation_feed_cycle_state tests/test_ip_reputation_feed_cycle_store tests/test_ip_reputation_feed_recovery tests/test_ip_reputation_feed_download tests/test_ip_reputation_feed_validate tests/test_ip_reputation_feed_ingest tests/test_ip_reputation_feed_store_memory tests/test_ip_reputation_feed_trie tests/test_ip_reputation_feed_aggregate tests/test_ip_reputation_feed_acquire tests/test_ip_reputation_feed_snapshot_store tests/test_ip_reputation_feed_store tests/test_ip_reputation_discovery tests/test_address_manager tests/test_provider_secrets tests/test_abuseipdb_parse tests/test_abuseipdb_client tests/test_abuseipdb_worker tests/test_spamhaus_dqs_client tests/test_spamhaus_dqs_worker tests/test_spamcop_client tests/test_spamcop_worker tests/test_dronebl_client tests/test_dronebl_worker tests/test_psbl_client tests/test_psbl_worker tests/test_uceprotect_client tests/test_uceprotect_worker tests/test_tor_exit_client tests/test_tor_directory tests/test_tor_directory_cache tests/test_tor_directory_download tests/test_ip_reputation tests/test_ipc tests/test_readonly_ipc tests/test_feed_admin_ipc tests/test_config tests/test_logger tests/test_core_lifecycle tests/test_status tests/test_audit_engine tests/test_vulnerability_inventory tests/test_vulnerability_vuxml tests/test_integrity_signature_verify tests/test_integrity_audit_signature tests/test_integrity_db tests/test_integrity_baseline tests/test_integrity_scan tests/test_integrity_compare tests/test_integrity_profile tests/fuzz_ssh_parser tests/eval_ssh_detection tests/audit_ssh_log tests/test_notify_publisher tests/test_notify_integration tests/test_jail_activity tests/test_service_activity

test: airbotz airbotz-integrity-sign test-cli-inventory-filters test-cli-config-fallback tests/test_abuseipdb_parse tests/test_network_context tests/test_pf_rules tests/test_ssh tests/test_net_packet tests/test_network_ipv6_udp_scan tests/test_ssh_blocking tests/test_pf tests/test_ssh_rotation tests/test_ssh_detection tests/test_storage tests/test_address_manager tests/test_provider_secrets tests/test_abuseipdb_client tests/test_abuseipdb_worker tests/test_spamhaus_dqs_client tests/test_spamhaus_dqs_worker tests/test_spamcop_client tests/test_spamcop_worker tests/test_dronebl_client tests/test_dronebl_worker tests/test_psbl_client tests/test_psbl_worker tests/test_uceprotect_client tests/test_uceprotect_worker tests/test_tor_exit_client tests/test_tor_directory tests/test_tor_directory_cache tests/test_tor_directory_download tests/test_ip_reputation tests/test_ip_reputation_history tests/test_ip_reputation_scheduler tests/test_ip_reputation_pending tests/test_ip_reputation_feed tests/test_ip_reputation_feed_metadata tests/test_ip_reputation_feed_store tests/test_ip_reputation_feed_snapshot tests/test_ip_reputation_feed_snapshot_store tests/test_ip_reputation_feed_catalog tests/test_ip_reputation_feed_approval tests/test_ip_reputation_feed_approval_transition tests/test_ip_reputation_feed_approval_audit tests/test_ip_reputation_feed_approval_codec tests/test_ip_reputation_feed_approval_store tests/test_ip_reputation_feed_scheduler tests/test_ip_reputation_feed_batch tests/test_ip_reputation_feed_cycle tests/test_ip_reputation_feed_cycle_state tests/test_ip_reputation_feed_cycle_store tests/test_ip_reputation_feed_recovery tests/test_ip_reputation_feed_download tests/test_ip_reputation_feed_validate tests/test_ip_reputation_feed_ingest tests/test_ip_reputation_feed_store_memory tests/test_ip_reputation_feed_trie tests/test_ip_reputation_feed_aggregate tests/test_ip_reputation_feed_acquire tests/test_ip_reputation_feed_download_https.sh tests/feed_https_test_server.py tests/test_ip_reputation_discovery tests/test_ipc tests/test_config tests/test_logger tests/test_core_lifecycle tests/test_status tests/test_audit_engine tests/test_vulnerability_inventory tests/test_vulnerability_vuxml tests/test_integrity_db tests/test_integrity_baseline tests/test_integrity_scan tests/test_integrity_compare tests/test_integrity_profile test-integrity-sign test-rcd test-install test-notify-frontend test-notify-publisher test-notify-integration test-jail-activity test-service-activity tests/test_rc_dependencies tests/test_rc_dependencies_scan test-rc-dependencies test-rc-dependencies-scan test-interface-launchers test-readonly-ipc test-feed-admin-ipc tests/test_cleanup_identity tests/test_cleanup_deadline tests/test_audit_worker_snapshot tests/test_audit_worker_protocol
	./tests/test_ssh
	./tests/test_net_packet
	./tests/test_pf_rules
	./tests/test_network_ipv6_udp_scan
	./tests/test_network_context
	./tests/test_ssh_blocking
	./tests/test_pf
	./tests/test_ssh_rotation
	./tests/test_ssh_detection
	./tests/test_storage
	./tests/test_ip_reputation_history
	./tests/test_ip_reputation_scheduler
	./tests/test_ip_reputation_pending
	./tests/test_ip_reputation_feed
	./tests/test_ip_reputation_feed_metadata
	./tests/test_ip_reputation_feed_snapshot
	./tests/test_ip_reputation_feed_snapshot_store
	./tests/test_ip_reputation_feed_catalog
	./tests/test_ip_reputation_feed_approval
	./tests/test_ip_reputation_feed_approval_transition
	./tests/test_ip_reputation_feed_approval_audit
	./tests/test_ip_reputation_feed_approval_codec
	./tests/test_ip_reputation_feed_approval_store
	./tests/test_ip_reputation_feed_scheduler
	./tests/test_ip_reputation_feed_batch
	./tests/test_ip_reputation_feed_cycle
	./tests/test_ip_reputation_feed_cycle_state
	./tests/test_ip_reputation_feed_cycle_store
	./tests/test_ip_reputation_feed_recovery
	./tests/test_ip_reputation_feed_validate
	./tests/test_ip_reputation_feed_ingest
	./tests/test_ip_reputation_feed_store_memory
	./tests/test_ip_reputation_feed_trie
	./tests/test_ip_reputation_feed_aggregate
	sh tests/test_ip_reputation_feed_download_https.sh ./tests/test_ip_reputation_feed_download ./tests/test_ip_reputation_feed_acquire
	./tests/test_ip_reputation_feed_store
	./tests/test_ip_reputation_discovery
	./tests/test_address_manager
	./tests/test_provider_secrets
	./tests/test_abuseipdb_parse
	./tests/test_abuseipdb_client
	./tests/test_abuseipdb_worker
	./tests/test_spamhaus_dqs_client
	./tests/test_spamhaus_dqs_worker
	./tests/test_spamcop_client
	./tests/test_dronebl_client
	./tests/test_psbl_client
	./tests/test_psbl_worker
	./tests/test_uceprotect_client
	./tests/test_uceprotect_worker
	./tests/test_tor_exit_client
	./tests/test_tor_directory
	./tests/test_tor_directory_cache
	./tests/test_tor_directory_download
	./tests/test_dronebl_worker
	./tests/test_spamcop_worker
	./tests/test_ip_reputation
	./tests/test_ipc
	./tests/test_config
	./tests/test_logger
	./tests/test_core_lifecycle
	./tests/test_audit_worker_snapshot
	./tests/test_audit_worker_protocol
	./tests/test_status
	./tests/test_audit_engine
	./tests/test_vulnerability_inventory
	./tests/test_vulnerability_vuxml
	./tests/test_integrity_db
	./tests/test_integrity_baseline
	./tests/test_integrity_scan
	./tests/test_integrity_compare
	./tests/test_integrity_profile
	./tests/test_cleanup_identity
	./tests/test_cleanup_deadline

test-notify-publisher: tests/test_notify_publisher
	./tests/test_notify_publisher

test-notify-frontend:
	sh tests/test_notify_frontend.sh

# Validate ARP/IPv6 CLI inventory filter argument handling.
test-cli-inventory-filters: airbotz
	sh tests/test_cli_inventory_filters.sh

# Ensure non-read-only audit control is unavailable through invalid-config fallback.
test-cli-config-fallback: airbotz
	sh tests/test_cli_config_fallback.sh

# Validate independent terminal and KDE session launchers.
test-interface-launchers:
	sh tests/test_interface_launchers.sh

# Runs against the real FreeBSD rc.subr/daemon(8); skips on other systems.
test-rcd:
	sh tests/test_rcd.sh

# Exercises install layout and permissions under a disposable DESTDIR only.
test-install: airbotz airbotz-integrity-sign
	sh tests/test_install.sh

test-pf-live: tests/test_pf_live
	@echo "Run with root privileges: ./tests/test_pf_live"

.PHONY: test-cli-inventory-filters test-cli-config-fallback all gui install-gui clean test test-integrity-sign test-integrity-audit-signature test-rcd test-install test-pf-live test-ssh-log-audit fuzz-ssh bench-ssh-detection eval-ssh-detection test-notify-frontend test-notify-publisher test-notify-integration test-jail-activity test-service-activity test-rc-dependencies test-interface-launchers test-readonly-ipc test-feed-admin-ipc install uninstall

install: airbotz airbotz-integrity-sign
	install -d $(DESTDIR)$(PREFIX)/sbin $(DESTDIR)$(BINDIR) $(DESTDIR)$(LIBEXECDIR) $(DESTDIR)$(PREFIX)/etc/airbotz $(DESTDIR)$(RCDIR)
	install -m 0555 airbotz $(DESTDIR)$(PREFIX)/sbin/airbotz
	install -m 0555 airbotz-integrity-sign $(DESTDIR)$(PREFIX)/sbin/airbotz-integrity-sign
	install -m 0555 tools/airbotz-notify.sh $(DESTDIR)$(LIBEXECDIR)/airbotz-notify.sh
	sed 's|@PREFIX@|$(PREFIX)|g' tools/airbotz-cli.sh > $(DESTDIR)$(BINDIR)/airbotz-cli
	chmod 0555 $(DESTDIR)$(BINDIR)/airbotz-cli
	sed 's|@PREFIX@|$(PREFIX)|g' tools/airbotz-notify-agent.sh > $(DESTDIR)$(BINDIR)/airbotz-notify-agent
	chmod 0555 $(DESTDIR)$(BINDIR)/airbotz-notify-agent
	install -m 0640 config/airbotz.conf $(DESTDIR)$(PREFIX)/etc/airbotz/airbotz.conf.sample
	sed 's|@PREFIX@|$(PREFIX)|g' rc.d/airbotz > $(DESTDIR)$(RCDIR)/airbotz
	chmod 0555 $(DESTDIR)$(RCDIR)/airbotz

# Remove only files owned by this package. Preserve live configuration and
# user data; remove directories only when empty.
uninstall:
	rm -f $(DESTDIR)$(PREFIX)/sbin/airbotz
	rm -f $(DESTDIR)$(PREFIX)/sbin/airbotz-integrity-sign
	rm -f $(DESTDIR)$(BINDIR)/airbotz-cli $(DESTDIR)$(BINDIR)/airbotz-gui $(DESTDIR)$(BINDIR)/airbotz-notify-agent
	rm -f $(DESTDIR)$(LIBEXECDIR)/airbotz-dashboard
	rm -f $(DESTDIR)$(LIBEXECDIR)/airbotz-notify.sh
	rm -f $(DESTDIR)$(PREFIX)/etc/airbotz/airbotz.conf.sample
	rm -f $(DESTDIR)$(RCDIR)/airbotz
	-rmdir $(DESTDIR)$(LIBEXECDIR) 2>/dev/null || true
	-rmdir $(DESTDIR)$(BINDIR) 2>/dev/null || true
	-rmdir $(DESTDIR)$(PREFIX)/sbin 2>/dev/null || true
	-rmdir $(DESTDIR)$(PREFIX)/etc/airbotz 2>/dev/null || true
	-rmdir $(DESTDIR)$(PREFIX)/etc 2>/dev/null || true
	-rmdir $(DESTDIR)$(PREFIX) 2>/dev/null || true
	-rmdir $(DESTDIR)$(RCDIR) 2>/dev/null || true

# Optional dashboard installation; does not affect daemon/CLI/notification agent.
install-gui: gui
	install -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(LIBEXECDIR) $(DESTDIR)$(PREFIX)/share/airbotz/translations
	install -m 0555 airbotz-dashboard $(DESTDIR)$(LIBEXECDIR)/airbotz-dashboard
	install -m 0444 src/gui/translations/es.json src/gui/translations/en.json src/gui/translations/et.json src/gui/translations/nl.json src/gui/translations/fr.json src/gui/translations/pt.json src/gui/translations/zh.json src/gui/translations/hi.json src/gui/translations/ru.json src/gui/translations/ar.json $(DESTDIR)$(PREFIX)/share/airbotz/translations/
	sed 's|@PREFIX@|$(PREFIX)|g' tools/airbotz-gui.sh > $(DESTDIR)$(BINDIR)/airbotz-gui
	chmod 0555 $(DESTDIR)$(BINDIR)/airbotz-gui

# Load generated dependencies after defining the default target and recipes.
DEP=
.for obj in ${OBJ}
DEP+=${obj:R}.d
.endfor

# Automatically track header dependencies for incremental daemon builds.
.for dep in ${DEP}
.sinclude "${dep}"
.endfor

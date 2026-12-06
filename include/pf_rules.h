#ifndef AIRBOTZ_PF_RULES_H
#define AIRBOTZ_PF_RULES_H
#include <stddef.h>
#include <stdint.h>
#define PF_RULES_MAX 256
#define PF_RULE_TEXT_MAX 384
#define PF_RULES_MAX_BYTES 262144
enum pf_rule_action { PF_RULE_ACTION_PASS=1, PF_RULE_ACTION_BLOCK=2 };
enum pf_rule_direction { PF_RULE_DIRECTION_UNKNOWN=0, PF_RULE_DIRECTION_IN=1, PF_RULE_DIRECTION_OUT=2 };
enum pf_rule_family { PF_RULE_FAMILY_UNSPECIFIED=0, PF_RULE_FAMILY_INET=1, PF_RULE_FAMILY_INET6=2 };
struct pf_rule_record {
 unsigned number;
 enum pf_rule_action action;
 enum pf_rule_direction direction;
 enum pf_rule_family family;
 unsigned quick:1, keep_state:1, source_any:1, destination_any:1, has_port:1, has_table:1;
 unsigned table_empty:1, logged:1, on_wlan0:1;
 uint64_t evaluations, packets, bytes, states, state_creations;
 unsigned counters_present:1;
 char text[PF_RULE_TEXT_MAX];
};
struct pf_rules_report {
 struct pf_rule_record rules[PF_RULES_MAX];
 size_t rule_count, ignored_non_filter_rules, pass_rules, block_rules;
 size_t broad_outbound_pass_rules, inbound_any_source_service_rules;
 size_t ipv4_only_rules, ipv6_only_rules, dual_stack_unspecified_rules, table_referenced_rules;
 size_t empty_table_references, logged_block_rules, unlogged_block_rules;
 size_t quick_pass_rules, quick_block_rules, wlan0_rules;
 uint64_t pass_packets, block_packets;
};
int pf_rules_parse_verbose(const char *output, size_t length, struct pf_rules_report *report);
#endif

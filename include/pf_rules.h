#ifndef AIRBOTZ_PF_RULES_H
#define AIRBOTZ_PF_RULES_H
#include <stddef.h>
#include <stdint.h>
#define PF_RULES_MAX 256
#define PF_RULE_TEXT_MAX 384
#define PF_RULES_MAX_BYTES 262144
#define PF_TABLES_MAX 128
#define PF_TABLE_NAME_MAX 64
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
 unsigned source_negated:1, destination_negated:1;
 uint16_t port_number;
 char source_table[PF_TABLE_NAME_MAX];
 char destination_table[PF_TABLE_NAME_MAX];
 uint64_t evaluations, packets, bytes, states, state_creations;
 unsigned counters_present:1, last_active_present:1;
 unsigned counter_fields_present;
 char last_active[20]; /* local pfctl timestamp; timezone is not implied */
 char text[PF_RULE_TEXT_MAX];
};
struct pf_rules_report {
 struct pf_rule_record rules[PF_RULES_MAX];
 size_t rule_count, ignored_non_filter_rules, ignored_preamble_lines, pass_rules, block_rules;
 size_t broad_outbound_pass_rules, inbound_any_source_service_rules;
 size_t inbound_any_source_ssh_pass_rules;
 size_t ipv4_inbound_table_block_rules, empty_ipv4_inbound_table_block_rules;
 size_t ipv6_inbound_table_block_rules;
 size_t ipv4_only_rules, ipv6_only_rules, dual_stack_unspecified_rules, table_referenced_rules;
 size_t empty_table_references, logged_block_rules, unlogged_block_rules;
 size_t quick_pass_rules, quick_block_rules, wlan0_rules;
 char referenced_tables[PF_TABLES_MAX][PF_TABLE_NAME_MAX];
 size_t referenced_table_count;
 uint64_t pass_packets, block_packets;
};
struct pf_table_inventory {
 char declared_tables[PF_TABLES_MAX][PF_TABLE_NAME_MAX];
 size_t declared_table_count;
 char missing_tables[PF_TABLES_MAX][PF_TABLE_NAME_MAX];
 size_t missing_table_count;
 char unreferenced_tables[PF_TABLES_MAX][PF_TABLE_NAME_MAX];
 size_t unreferenced_table_count;
};
int pf_rules_parse_verbose(const char *output, size_t length, struct pf_rules_report *report);
int pf_rules_analyze_tables(const char *table_output, size_t length,
    const struct pf_rules_report *rules, struct pf_table_inventory *inventory);
#endif

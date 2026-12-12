#include "pf_rules.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
int main(void) {
 static const char sample[]=
 "No ALTQ support in kernel\n"
 "ALTQ related functions disabled\n"
 "@0 scrub in on wlan0 all fragment reassemble\n"
 "\t[ Evaluations: 100 Packets: 80 Bytes: 9000 States: 0 ]\n"
 " [ Source Nodes: 0 Limit: 0 NAT/RDR: 0 Route: 0 ]\n"
 " [ Inserted: uid 0 pid 0 State Creations: 0 ]\n"
 " [ Last Active Time: N/A ]\n"
 "@0 block drop log all\n"
 " [ Evaluations: 100 Packets: 5 Bytes: 400 States: 0 ]\n"
 " [ Last Active Time: 2026-12-06 16:27:35 ]\n"
 "@1 block drop in quick on wlan0 inet from <airbotz_temp:0> to any\n"
 " [ Evaluations: 95 Packets: 0 Bytes: 0 States: 0 ]\n"
 "@2 block drop in quick on wlan0 inet from <__automatic_7f9f18f0_0:7> to any\n"
 " [ Evaluations: 95 Packets: 524 Bytes: 102833 States: 0 ]\n"
 "@3 pass out quick on wlan0 all flags S/SA keep state (if-bound)\n"
 " [ Evaluations: 90 Packets: 2939585 Bytes: 3070991071 States: 26 ]\n"
 " [ Inserted: uid 0 pid 0 State Creations: 5516 ]\n"
 " [ Last Active Time: 2026-12-06 16:27:35 ]\n"
 "@4 pass in quick on wlan0 inet proto tcp from any to (wlan0:1) port = 2222 flags S/SA keep state\n"
 " [ Evaluations: 80 Packets: 0 Bytes: 0 States: 0 ]\n"
 "@5 pass in quick on wlan0 inet6 proto ipv6-icmp all icmp6-type neighbrsol keep state\n"
 " [ Evaluations: 70 Packets: 10 Bytes: 720 States: 0 ]\n"
 "@6 block drop in quick on wlan0 from any to ! (wlan0:2)\n"
 " [ Evaluations: 70 Packets: 37792 Bytes: 15869892 States: 0 ]\n"
 "@7 pass quick proto tcp from <jails_inet:0> to any keep state\n";
 static const char tables[]=
 "airbotz_temp\n"
 "airbotz_perm\n"
 "__automatic_7f9f18f0_0\n"
 "jails_inet\n"
 "kde_peers\n";
 static const char tables_missing[]=
 "airbotz_temp\n"
 "airbotz_perm\n"
 "__automatic_7f9f18f0_0\n"
 "kde_peers\n";
 struct pf_rules_report r;struct pf_table_inventory inv;
 assert(pf_rules_parse_verbose(sample,sizeof(sample)-1,&r)==0);
 assert(r.rule_count==8&&r.ignored_non_filter_rules==1&&r.ignored_preamble_lines==2);
 assert(r.pass_rules==4&&r.block_rules==4);
 assert(r.broad_outbound_pass_rules==1&&r.inbound_any_source_service_rules==1);
 assert(r.inbound_any_source_ssh_pass_rules==1);
 assert(r.ipv4_inbound_table_block_rules==2);
 assert(r.empty_ipv4_inbound_table_block_rules==1);
 assert(r.ipv6_inbound_table_block_rules==0);
 assert(r.ipv4_only_rules==3&&r.ipv6_only_rules==1&&r.dual_stack_unspecified_rules==4);
 assert(r.table_referenced_rules==3&&r.empty_table_references==2);
 assert(r.referenced_table_count==3);
 assert(strcmp(r.referenced_tables[0],"airbotz_temp")==0);
 assert(strcmp(r.referenced_tables[1],"__automatic_7f9f18f0_0")==0);
 assert(strcmp(r.referenced_tables[2],"jails_inet")==0);
 assert(r.logged_block_rules==1&&r.unlogged_block_rules==3);
 assert(r.quick_pass_rules==4&&r.quick_block_rules==3&&r.wlan0_rules==6);
 assert(r.pass_packets==2939595&&r.block_packets==38321);
 assert(r.rules[3].keep_state&&r.rules[3].quick&&r.rules[3].state_creations==5516);
 assert(r.rules[0].last_active_present);
 assert(strcmp(r.rules[0].last_active,"2026-12-06 16:27:35")==0);
 assert(!r.rules[2].last_active_present);
 assert(r.rules[4].has_port&&r.rules[4].source_any);
 assert(r.rules[4].port_number==2222);
 assert(strcmp(r.rules[1].source_table,"airbotz_temp")==0);
 assert(strcmp(r.rules[2].source_table,"__automatic_7f9f18f0_0")==0);
 assert(pf_rules_analyze_tables(tables,sizeof(tables)-1,&r,&inv)==0);
 assert(inv.declared_table_count==5&&inv.missing_table_count==0&&inv.unreferenced_table_count==2);
 assert(strcmp(inv.unreferenced_tables[0],"airbotz_perm")==0);
 assert(strcmp(inv.unreferenced_tables[1],"kde_peers")==0);
 assert(pf_rules_analyze_tables(tables_missing,sizeof(tables_missing)-1,&r,&inv)==0);
 assert(inv.missing_table_count==1&&strcmp(inv.missing_tables[0],"jails_inet")==0);
 assert(pf_rules_analyze_tables("",0,&r,&inv)==0&&inv.missing_table_count==3);
 assert(pf_rules_analyze_tables("bad table name\n",15,&r,&inv)==-1);
 static const char table_counts[]=
 "@1 block in quick inet from <zero_table:000> to any\n"
 "@2 block in quick inet from <nonzero_table:0007> to any\n";
 assert(pf_rules_parse_verbose(table_counts,sizeof(table_counts)-1,&r)==0);
 assert(r.rule_count==2&&r.table_referenced_rules==2);
 assert(r.empty_table_references==1);
 assert(r.rules[0].table_empty&&!r.rules[1].table_empty);
 static const char duplicate_packet_counter[]=
 "@1 pass out all from any to any\n"
 " [ Evaluations: 2 Packets: 1 Bytes: 64 States: 0 ]\n"
 " [ Packets: 1 ]\n";
 assert(pf_rules_parse_verbose(duplicate_packet_counter,sizeof(duplicate_packet_counter)-1,&r)==-1);
 static const char duplicate_other_counters[]=
 "@1 pass out all from any to any\n"
 " [ Evaluations: 2 Packets: 1 Bytes: 64 States: 0 ]\n"
 " [ Bytes: 64 ]\n";
 static const char duplicate_evaluations[]=
 "@1 pass out all from any to any\n"
 " [ Evaluations: 2 Packets: 1 Bytes: 64 States: 0 ]\n"
 " [ Evaluations: 3 ]\n";
 static const char duplicate_states[]=
 "@1 pass out all from any to any\n"
 " [ Evaluations: 2 Packets: 1 Bytes: 64 States: 0 ]\n"
 " [ States: 1 ]\n";
 static const char duplicate_state_creations[]=
 "@1 pass out all from any to any\n"
 " [ Evaluations: 2 Packets: 1 Bytes: 64 States: 0 ]\n"
 " [ Inserted: uid 0 pid 0 State Creations: 1 ]\n"
 " [ Inserted: uid 0 pid 0 State Creations: 1 ]\n";
 static const char duplicate_same_line[]=
 "@1 pass out all from any to any\n"
 " [ Packets: 1 Packets: 2 ]\n";
 assert(pf_rules_parse_verbose(duplicate_other_counters,sizeof(duplicate_other_counters)-1,&r)==-1);
 assert(pf_rules_parse_verbose(duplicate_evaluations,sizeof(duplicate_evaluations)-1,&r)==-1);
 assert(pf_rules_parse_verbose(duplicate_states,sizeof(duplicate_states)-1,&r)==-1);
 assert(pf_rules_parse_verbose(duplicate_state_creations,sizeof(duplicate_state_creations)-1,&r)==-1);
 assert(pf_rules_parse_verbose(duplicate_same_line,sizeof(duplicate_same_line)-1,&r)==-1);
 static const char freebsd_last_active[]=
 "@1 pass out all from any to any\n"
 " [ Last Active Time: Sat Dec 12 19:02:30 2026 ]\n";
 static const char freebsd_single_digit_day[]=
 "@1 pass out all from any to any\n"
 " [ Last Active Time: Sat Dec  6 19:02:30 2026 ]\n";
 static const char no_last_active[]=
 "@1 pass out all from any to any\n"
 " [ Last Active Time: N/A ]\n";
 static const char malformed_last_active[]=
 "@1 pass out all from any to any\n"
 " [ Last Active Time: 2026-02-30 16:27:35 ]\n";
 static const char duplicate_last_active[]=
 "@1 pass out all from any to any\n"
 " [ Last Active Time: 2026-12-06 16:27:35 ]\n"
 " [ Last Active Time: 2026-12-06 16:27:36 ]\n";
 static const char malformed_time_shape[]=
 "@1 pass out all from any to any\n"
 " [ Last Active Time: 2026/12/06 16:27:35 ]\n";
 static const char valid_leap_day[]=
 "@1 pass out all from any to any\n"
 " [ Last Active Time: 2000-02-29 23:59:59 ]\n";
 static const char invalid_century_leap_day[]=
 "@1 pass out all from any to any\n"
 " [ Last Active Time: 1900-02-29 12:00:00 ]\n";
 static const char invalid_hour[]=
 "@1 pass out all from any to any\n"
 " [ Last Active Time: 2024-02-29 24:00:00 ]\n";
 static const char duplicate_timestamp_same_line[]=
 "@1 pass out all from any to any\n"
 " [ Last Active Time: 2026-12-06 16:27:35 Last Active Time: 2026-12-06 16:27:36 ]\n";
 static const char trailing_timestamp_garbage[]=
 "@1 pass out all from any to any\n"
 " [ Last Active Time: 2026-12-06 16:27:35 junk ]\n";
 assert(pf_rules_parse_verbose(no_last_active,sizeof(no_last_active)-1,&r)==0);
 assert(r.rules[0].last_active_present==0);
 assert(pf_rules_parse_verbose(freebsd_last_active,sizeof(freebsd_last_active)-1,&r)==0);
 assert(r.rules[0].last_active_present&&strcmp(r.rules[0].last_active,"2026-12-12 19:02:30")==0);
 assert(pf_rules_parse_verbose(freebsd_single_digit_day,sizeof(freebsd_single_digit_day)-1,&r)==0);
 assert(strcmp(r.rules[0].last_active,"2026-12-06 19:02:30")==0);
 assert(pf_rules_parse_verbose(malformed_last_active,sizeof(malformed_last_active)-1,&r)==-1);
 assert(pf_rules_parse_verbose(duplicate_last_active,sizeof(duplicate_last_active)-1,&r)==-1);
 assert(pf_rules_parse_verbose(malformed_time_shape,sizeof(malformed_time_shape)-1,&r)==-1);
 assert(pf_rules_parse_verbose(valid_leap_day,sizeof(valid_leap_day)-1,&r)==0);
 assert(r.rules[0].last_active_present&&strcmp(r.rules[0].last_active,"2000-02-29 23:59:59")==0);
 assert(pf_rules_parse_verbose(invalid_century_leap_day,sizeof(invalid_century_leap_day)-1,&r)==-1);
 assert(pf_rules_parse_verbose(invalid_hour,sizeof(invalid_hour)-1,&r)==-1);
 assert(pf_rules_parse_verbose(duplicate_timestamp_same_line,sizeof(duplicate_timestamp_same_line)-1,&r)==-1);
 assert(pf_rules_parse_verbose(trailing_timestamp_garbage,sizeof(trailing_timestamp_garbage)-1,&r)==-1);
 static const char trailing_counter_garbage[]=
 "@1 pass out all from any to any\n"
 " [ Packets: 1 ] trailing\n";
 static const char missing_counter_close[]=
 "@1 pass out all from any to any\n"
 " [ Packets: 1\n";
 static const char extra_counter_bracket[]=
 "@1 pass out all from any to any\n"
 " [ Packets: 1 ]]\n";
 static const char nested_counter_bracket[]=
 "@1 pass out all from any to any\n"
 " [[ Packets: 1 ]\n";
 assert(pf_rules_parse_verbose(trailing_counter_garbage,sizeof(trailing_counter_garbage)-1,&r)==-1);
 assert(pf_rules_parse_verbose(missing_counter_close,sizeof(missing_counter_close)-1,&r)==-1);
 assert(pf_rules_parse_verbose(extra_counter_bracket,sizeof(extra_counter_bracket)-1,&r)==-1);
 assert(pf_rules_parse_verbose(nested_counter_bracket,sizeof(nested_counter_bracket)-1,&r)==-1);
 static const char counter_overflow[]=
 "@1 pass out all from any to any\n"
 " [ Packets: 18446744073709551615 ]\n"
 "@2 pass out all from any to any\n"
 " [ Packets: 1 ]\n";
 assert(pf_rules_parse_verbose(counter_overflow,sizeof(counter_overflow)-1,&r)==-1);
 static const char malformed_table[]=
 "@1 block in quick inet from <bad_table:184467440737095516160> to any\n";
 assert(pf_rules_parse_verbose(malformed_table,sizeof(malformed_table)-1,&r)==-1);
 static const char trailing_table[]=
 "@1 block in quick inet from <bad_table:1>suffix to any\n";
 assert(pf_rules_parse_verbose(trailing_table,sizeof(trailing_table)-1,&r)==-1);
 static const char negated[]=
 "@1 block drop in quick inet all from ! <trusted_sources:3> to any\n"
 " [ Evaluations: 4 Packets: 2 Bytes: 128 States: 0 ]\n"
 "@2 pass in quick inet from !<excluded_sources:0> to any port 2222 keep state\n";
 assert(pf_rules_parse_verbose(negated,sizeof(negated)-1,&r)==0);
 assert(r.rule_count==2&&r.table_referenced_rules==2);
 assert(r.referenced_table_count==2);
 assert(strcmp(r.referenced_tables[0],"trusted_sources")==0);
 assert(strcmp(r.referenced_tables[1],"excluded_sources")==0);
 assert(r.rules[0].source_negated&&r.rules[0].source_table[0]!='\0');
 assert(!r.rules[0].source_any);
 assert(r.rules[1].source_negated&&r.rules[1].source_table[0]!='\0');
 assert(r.ipv4_inbound_table_block_rules==0);
 static const char negated_any[]=
 "@3 pass out quick all from ! any to any keep state\n"
 "@4 pass out quick all from any to ! any keep state\n";
 assert(pf_rules_parse_verbose(negated_any,sizeof(negated_any)-1,&r)==0);
 assert(r.rule_count==2&&r.broad_outbound_pass_rules==0);
 assert(!r.rules[0].source_any&&r.rules[0].destination_any&&r.rules[0].source_negated);
 assert(r.rules[1].source_any&&!r.rules[1].destination_any&&r.rules[1].destination_negated);
 assert(pf_rules_parse_verbose(NULL,0,&r)==0&&r.rule_count==0);
 assert(pf_rules_parse_verbose(sample,sizeof(sample),&r)==-1);
 assert(pf_rules_parse_verbose("@x pass in\n",11,&r)==-1);
 assert(pf_rules_parse_verbose("@1 pass in\n",11,&r)==0);
 assert(pf_rules_parse_verbose("garbage\n",8,&r)==-1);
 assert(pf_rules_parse_verbose("@1 pass in\0x\n",14,&r)==-1);
 assert(pf_rules_parse_verbose("@1 pass in\n",PF_RULES_MAX_BYTES+1,&r)==-1);
 puts("PASS: bounded PF parsing, table consistency, counters and risk-pattern classification");
 return 0;
}

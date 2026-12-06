#include "pf_rules.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
int main(void) {
 static const char sample[]=
 "@0 scrub in on wlan0 all fragment reassemble\n"
 "\t[ Evaluations: 100 Packets: 80 Bytes: 9000 States: 0 ]\n"
 "@0 block drop log all\n"
 " [ Evaluations: 100 Packets: 5 Bytes: 400 States: 0 ]\n"
 "@1 block drop in quick on wlan0 inet from <airbotz_temp:0> to any\n"
 " [ Evaluations: 95 Packets: 0 Bytes: 0 States: 0 ]\n"
 "@2 block drop in quick on wlan0 inet from <__automatic_7f9f18f0_0:7> to any\n"
 " [ Evaluations: 95 Packets: 524 Bytes: 102833 States: 0 ]\n"
 "@3 pass out quick on wlan0 all flags S/SA keep state (if-bound)\n"
 " [ Evaluations: 90 Packets: 2939585 Bytes: 3070991071 States: 26 ]\n"
 " [ Inserted: uid 0 pid 0 State Creations: 5516 ]\n"
 "@4 pass in quick on wlan0 inet proto tcp from any to (wlan0:1) port = 2222 flags S/SA keep state\n"
 " [ Evaluations: 80 Packets: 0 Bytes: 0 States: 0 ]\n"
 "@5 pass in quick on wlan0 inet6 proto ipv6-icmp all icmp6-type neighbrsol keep state\n"
 " [ Evaluations: 70 Packets: 10 Bytes: 720 States: 0 ]\n"
 "@6 block drop in quick on wlan0 from any to ! (wlan0:2)\n"
 " [ Evaluations: 70 Packets: 37792 Bytes: 15869892 States: 0 ]\n"
 "@7 pass quick proto tcp from <jails_inet:0> to any keep state\n";
 struct pf_rules_report r;
 assert(pf_rules_parse_verbose(sample,sizeof(sample)-1,&r)==0);
 assert(r.rule_count==8&&r.ignored_non_filter_rules==1);
 assert(r.pass_rules==4&&r.block_rules==4);
 assert(r.broad_outbound_pass_rules==1&&r.inbound_any_source_service_rules==1);
 assert(r.ipv4_only_rules==3&&r.ipv6_only_rules==1&&r.dual_stack_unspecified_rules==4);
 assert(r.table_referenced_rules==3&&r.empty_table_references==2);
 assert(r.logged_block_rules==1&&r.unlogged_block_rules==3);
 fprintf(stderr,"PF fixture counts: quick_pass=%zu quick_block=%zu wlan0=%zu\\n",r.quick_pass_rules,r.quick_block_rules,r.wlan0_rules);\n assert(r.quick_pass_rules==3);\n assert(r.quick_block_rules==3);\n assert(r.wlan0_rules==6);
 assert(r.pass_packets==2939595&&r.block_packets==38321);
 assert(r.rules[3].keep_state&&r.rules[3].quick&&r.rules[3].state_creations==5516);
 assert(r.rules[4].has_port&&r.rules[4].source_any);
 assert(pf_rules_parse_verbose(NULL,0,&r)==0&&r.rule_count==0);
 assert(pf_rules_parse_verbose(sample,sizeof(sample),&r)==-1);
 assert(pf_rules_parse_verbose("@x pass in\n",11,&r)==-1);
 assert(pf_rules_parse_verbose("@1 pass in\n",11,&r)==0);
 assert(pf_rules_parse_verbose("garbage\n",8,&r)==-1);
 assert(pf_rules_parse_verbose("@1 pass in\0x\n",14,&r)==-1);
 assert(pf_rules_parse_verbose("@1 pass in\n",PF_RULES_MAX_BYTES+1,&r)==-1);
 puts("PASS: bounded PF parsing, live-ruleset patterns, empty tables and counters");
 return 0;
}

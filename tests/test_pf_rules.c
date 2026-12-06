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
 "@2 pass out quick on wlan0 all flags S/SA keep state (if-bound)\n"
 " [ Evaluations: 90 Packets: 700 Bytes: 80000 States: 4 ]\n"
 " [ Inserted: uid 0 pid 0 State Creations: 12 ]\n"
 "@3 pass in quick on wlan0 inet proto tcp from any to (wlan0:1) port = 2222 flags S/SA keep state\n"
 " [ Evaluations: 80 Packets: 0 Bytes: 0 States: 0 ]\n"
 "@4 pass in quick on wlan0 inet6 proto ipv6-icmp all icmp6-type neighbrsol keep state\n"
 " [ Evaluations: 70 Packets: 10 Bytes: 720 States: 0 ]\n"
 "@5 pass quick proto tcp from <jails_inet:0> to any keep state\n";
 struct pf_rules_report r;
 assert(pf_rules_parse_verbose(sample,sizeof(sample)-1,&r)==0);
 assert(r.rule_count==6&&r.ignored_non_filter_rules==1);
 assert(r.pass_rules==4&&r.block_rules==2);
 assert(r.broad_outbound_pass_rules==1&&r.inbound_any_source_service_rules==1);
 assert(r.ipv4_only_rules==2&&r.ipv6_only_rules==1&&r.dual_stack_unspecified_rules==3);
 assert(r.table_referenced_rules==2&&r.pass_packets==710&&r.block_packets==5);
 assert(r.rules[2].keep_state&&r.rules[2].quick&&r.rules[2].state_creations==12);
 assert(r.rules[3].has_port&&r.rules[3].source_any);
 assert(pf_rules_parse_verbose(NULL,0,&r)==0&&r.rule_count==0);
 assert(pf_rules_parse_verbose(sample,sizeof(sample),&r)==-1);
 assert(pf_rules_parse_verbose("@x pass in\n",11,&r)==-1);
 assert(pf_rules_parse_verbose("@1 pass in\n",11,&r)==0);
 assert(pf_rules_parse_verbose("garbage\n",8,&r)==-1);
 assert(pf_rules_parse_verbose("@1 pass in\0x\n",14,&r)==-1);
 assert(pf_rules_parse_verbose("@1 pass in\n",PF_RULES_MAX_BYTES+1,&r)==-1);
 puts("PASS: bounded PF verbose parsing, tab whitespace, counters and exposure heuristics");
 return 0;
}

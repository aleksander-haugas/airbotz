#include "pf_rules.h"
#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

static int number_after(const char *line, const char *label, uint64_t *value) {
 const char *p=strstr(line,label); char *end; unsigned long long v;
 if(!p) return 0;
 p+=strlen(label);
 while(*p==' '||*p=='\t') p++;
 if(!isdigit((unsigned char)*p)) return -1;
 errno=0; v=strtoull(p,&end,10);
 if(errno==ERANGE||end==p||(*end!=' '&&*end!='\t'&&*end!=']'&&*end!='\r')) return -1;
 *value=(uint64_t)v; return 1;
}
static int header(const char *line,unsigned *number,const char **body) {
 const char *p; char *end; unsigned long v;
 if(line[0]!='@') return 0;
 p=line+1;
 if(!isdigit((unsigned char)*p)) return -1;
 errno=0; v=strtoul(p,&end,10);
 if(errno==ERANGE||v>65535||end==p||*end!=' ') return -1;
 while(*end==' ') end++;
 if(!*end) return -1;
 *number=(unsigned)v; *body=end; return 1;
}
static int empty_table_token(const char *v) {
 const char *colon=strrchr(v,':'), *p;
 if(v[0]!='<'||!colon||colon[1]!='0') return 0;
 for(p=colon+1;*p&&*p!='>';p++) if(!isdigit((unsigned char)*p)) return 0;
 return *p=='>';
}
static int parse_body(const char *body,struct pf_rule_record *r) {
 char copy[PF_RULE_TEXT_MAX],*save=NULL,*w; size_t n=strlen(body); int all=0;
 if(!n||n>=sizeof(copy)) return -1;
 memcpy(copy,body,n+1); memcpy(r->text,body,n+1);
 r->source_any=1; r->destination_any=1;
 r->on_wlan0=strstr(body,"on wlan0")!=NULL;
 w=strtok_r(copy," \t",&save); if(!w) return -1;
 if(strcmp(w,"pass")==0) r->action=PF_RULE_ACTION_PASS;
 else if(strcmp(w,"block")==0) r->action=PF_RULE_ACTION_BLOCK;
 else return 1;
 while((w=strtok_r(NULL," \t",&save))!=NULL) {
  if(strcmp(w,"quick")==0) r->quick=1;
  else if(strcmp(w,"log")==0) r->logged=1;
  else if(strcmp(w,"in")==0) r->direction=PF_RULE_DIRECTION_IN;
  else if(strcmp(w,"out")==0) r->direction=PF_RULE_DIRECTION_OUT;
  else if(strcmp(w,"inet")==0) r->family=PF_RULE_FAMILY_INET;
  else if(strcmp(w,"inet6")==0) r->family=PF_RULE_FAMILY_INET6;
  else if(strcmp(w,"all")==0) all=1;
  else if(strcmp(w,"from")==0||strcmp(w,"to")==0) {
   int src=strcmp(w,"from")==0; char *v=strtok_r(NULL," \t",&save);
   if(!v) return -1;
   if(src) r->source_any=strcmp(v,"any")==0; else r->destination_any=strcmp(v,"any")==0;
   if(v[0]=='<') { r->has_table=1; if(empty_table_token(v))r->table_empty=1; }
  } else if(strcmp(w,"port")==0) r->has_port=1;
  else if(strcmp(w,"keep")==0) {
   char *v=strtok_r(NULL," \t",&save); if(!v||strcmp(v,"state")!=0) return -1; r->keep_state=1;
  }
 }
 if(all) r->source_any=r->destination_any=1;
 return 0;
}
static int parse_counters(const char *line,struct pf_rule_record *r) {
 uint64_t e=0,p=0,b=0,s=0,c=0; int found=0,rc;
 rc=number_after(line,"Evaluations:",&e); if(rc<0)return -1; found|=rc>0;
 rc=number_after(line,"Packets:",&p); if(rc<0)return -1; found|=rc>0;
 rc=number_after(line,"Bytes:",&b); if(rc<0)return -1; found|=rc>0;
 rc=number_after(line,"States:",&s); if(rc<0)return -1; found|=rc>0;
 rc=number_after(line,"State Creations:",&c); if(rc<0)return -1; found|=rc>0;
 if(strstr(line,"Evaluations:")||strstr(line,"Packets:")||strstr(line,"Bytes:")||strstr(line,"States:")||strstr(line,"State Creations:")) {
  if(!found||!strchr(line,']')) return -1;
  if(strstr(line,"Evaluations:"))r->evaluations=e;
  if(strstr(line,"Packets:"))r->packets=p;
  if(strstr(line,"Bytes:"))r->bytes=b;
  if(strstr(line,"States:"))r->states=s;
  if(strstr(line,"State Creations:"))r->state_creations=c;
  r->counters_present=1;
 }
 return 0;
}
int pf_rules_parse_verbose(const char *output,size_t length,struct pf_rules_report *report) {
 size_t pos=0; struct pf_rule_record *current=NULL;
 if(!report||(length&&!output)||length>PF_RULES_MAX_BYTES)return -1;
 memset(report,0,sizeof(*report)); if(!length)return 0;
 while(pos<length) {
  size_t start=pos,n; char line[PF_RULE_TEXT_MAX+64]; unsigned num=0; const char *body=NULL; int hr;
  while(pos<length&&output[pos]!='\n'){if(output[pos]=='\0')return -1;pos++;}
  if(pos==length)return -1;
  n=pos-start; pos++; if(n&&output[start+n-1]=='\r')n--;
  if(!n)continue; if(n>=sizeof(line))return -1;
  memcpy(line,output+start,n);line[n]='\0'; hr=header(line,&num,&body); if(hr<0)return -1;
  if(hr>0) {
   struct pf_rule_record parsed; int rc; memset(&parsed,0,sizeof(parsed)); parsed.number=num;
   rc=parse_body(body,&parsed);current=NULL;if(rc<0)return -1;
   if(rc>0){report->ignored_non_filter_rules++;continue;}
   if(report->rule_count>=PF_RULES_MAX)return -1;
   current=&report->rules[report->rule_count++];*current=parsed;
   if(current->action==PF_RULE_ACTION_PASS) {
    report->pass_rules++;
    if(current->quick)report->quick_pass_rules++;
    if(current->direction==PF_RULE_DIRECTION_OUT&&current->source_any&&current->destination_any)report->broad_outbound_pass_rules++;
    if(current->direction==PF_RULE_DIRECTION_IN&&current->source_any&&current->has_port)report->inbound_any_source_service_rules++;
   } else {
    report->block_rules++;
    if(current->quick)report->quick_block_rules++;
    if(current->logged)report->logged_block_rules++; else report->unlogged_block_rules++;
   }
   if(current->family==PF_RULE_FAMILY_INET)report->ipv4_only_rules++;
   else if(current->family==PF_RULE_FAMILY_INET6)report->ipv6_only_rules++;
   else report->dual_stack_unspecified_rules++;
   if(current->has_table) {report->table_referenced_rules++;if(current->table_empty)report->empty_table_references++;}
   if(current->on_wlan0)report->wlan0_rules++;
   continue;
  }
  {
   char *counter_line=line; int has_packets;
   while(*counter_line==' '||*counter_line=='\t')counter_line++;
   if(*counter_line!='[') return -1;
   has_packets=strstr(counter_line,"Packets:")!=NULL;
   if(current) {
    if(parse_counters(counter_line,current)!=0)return -1;
    if(has_packets) {
     if(current->action==PF_RULE_ACTION_PASS)report->pass_packets+=current->packets;
     else report->block_packets+=current->packets;
    }
   } else if(!strstr(counter_line,"Evaluations:")&&!strstr(counter_line,"Packets:")&&!strstr(counter_line,"Bytes:")&&!strstr(counter_line,"States:")&&!strstr(counter_line,"State Creations:")) return -1;
  }
 }
 return 0;
}

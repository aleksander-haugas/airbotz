#include "pf_rules.h"
#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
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
static int valid_table_name_char(unsigned char c) {
 return isalnum(c)||c=='_'||c=='-'||c=='.';
}
static int table_name_from_token(const char *token,char name[PF_TABLE_NAME_MAX],int *zero_count) {
 const char *start,*end,*colon,*p; size_t n;
 if(!token||token[0]!='<')return 0;
 start=token+1;end=strchr(start,'>');if(!end||end[1]!='\0')return -1;
 colon=memchr(start,':',(size_t)(end-start));
 if(colon) {
  unsigned long long entries; char count[32],*count_end; size_t count_len=(size_t)(end-colon-1);
  if(!count_len||count_len>=sizeof(count))return -1;
  for(p=colon+1;p<end;p++)if(!isdigit((unsigned char)*p))return -1;
  memcpy(count,colon+1,count_len);count[count_len]='\0';
  errno=0;entries=strtoull(count,&count_end,10);
  if(errno==ERANGE||count_end==count||*count_end!='\0')return -1;
  if(entries==0)*zero_count=1;
 } else colon=end;
 n=(size_t)(colon-start);
 if(!n||n>=PF_TABLE_NAME_MAX)return -1;
 for(p=start;p<colon;p++)if(!valid_table_name_char((unsigned char)*p))return -1;
 memcpy(name,start,n);name[n]='\0';return 1;
}
static int add_name(char names[PF_TABLES_MAX][PF_TABLE_NAME_MAX],size_t *count,const char *name) {
 size_t i;
 for(i=0;i<*count;i++)if(strcmp(names[i],name)==0)return 0;
 if(*count>=PF_TABLES_MAX)return -1;
 memcpy(names[*count],name,strlen(name)+1);(*count)++;return 0;
}
static int parse_body(const char *body,struct pf_rule_record *r,
    struct pf_rules_report *report) {
 char copy[PF_RULE_TEXT_MAX],*save=NULL,*w; size_t n=strlen(body);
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
  else if(strcmp(w,"all")==0) { /* protocol selector */ }
  else if(strcmp(w,"from")==0||strcmp(w,"to")==0) {
   int src=strcmp(w,"from")==0,zero=0,table_rc,negated=0; char *v=strtok_r(NULL," \t",&save);
   char table_name[PF_TABLE_NAME_MAX];
   if(!v) return -1;
   if(strcmp(v,"!")==0) { negated=1; v=strtok_r(NULL," \t",&save); if(!v) return -1; }
   else if(v[0]=='!'&&v[1]!='\0') { negated=1; v++; }
   if(src) { r->source_any=strcmp(v,"any")==0&&!negated; r->source_negated=negated; }
   else { r->destination_any=strcmp(v,"any")==0&&!negated; r->destination_negated=negated; }
   table_rc=table_name_from_token(v,table_name,&zero);
   if(table_rc<0)return -1;
   if(table_rc>0) {
    r->has_table=1;if(zero)r->table_empty=1;
    if(src) memcpy(r->source_table,table_name,strlen(table_name)+1);
    else memcpy(r->destination_table,table_name,strlen(table_name)+1);
    if(add_name(report->referenced_tables,&report->referenced_table_count,table_name)!=0)return -1;
   }
  } else if(strcmp(w,"port")==0) {
   char *v=strtok_r(NULL," \t",&save); char *end; unsigned long port;
   r->has_port=1;
   if(v&&(!strcmp(v,"=")||!strcmp(v,"==")))v=strtok_r(NULL," \t",&save);
   if(v&&isdigit((unsigned char)v[0])) {
    errno=0;port=strtoul(v,&end,10);
    if(errno==0&&*end=='\0'&&port>0&&port<=65535)r->port_number=(uint16_t)port;
   }
  }
  else if(strcmp(w,"keep")==0) {
   char *v=strtok_r(NULL," \t",&save); if(!v||strcmp(v,"state")!=0) return -1; r->keep_state=1;
  }
 }
 return 0;
}
static int metadata_line_valid(const char *line) {
 const char *p=line,*close,*tail;
 while(*p==' '||*p=='\t')p++;
 if(*p!='[')return 0;
 close=strchr(p+1,']');
 if(!close||strchr(close+1,']')||strchr(p+1,'['))return 0;
 tail=close+1;
 while(*tail==' '||*tail=='\t')tail++;
 return *tail=='\0';
}
static int parse_last_active(const char *line,struct pf_rule_record *r) {
 const char *p=strstr(line,"Last Active Time:"); size_t i;
 char normalized[20]; unsigned year,month,day,hour,minute,second,days;
 static const char *months[]={"Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"};
 if(!p)return 0;
 if(r->last_active_present||strstr(p+1,"Last Active Time:"))return -1;
 p+=strlen("Last Active Time:");
 while(*p==' '||*p=='\t')p++;
 if(strncmp(p,"N/A",3)==0) {
  const char *tail=p+3;
  while(*tail==' '||*tail=='\t')tail++;
  if(*tail!=']')return -1;
  tail++;while(*tail==' '||*tail=='\t')tail++;
  return *tail=='\0'?0:-1;
 }
 if(strlen(p)>=24 && p[3]==' ' && p[7]==' ' && p[10]==' ' &&
    p[13]==':' && p[16]==':' && p[19]==' ') {
  const char *tail=p+24; int m;
  while(*tail==' '||*tail=='\t')tail++;
  if(*tail!=']')return -1;
  tail++;while(*tail==' '||*tail=='\t')tail++;
  if(*tail!='\0')return -1;
  for(m=0;m<12;m++)if(memcmp(p+4,months[m],3)==0)break;
  if(m==12||(!isdigit((unsigned char)p[8])&&p[8]!=' ')||
     !isdigit((unsigned char)p[9])||(p[8]==' '&&p[9]==' '))return -1;
  if(!((memcmp(p,"Sun",3)==0)||(memcmp(p,"Mon",3)==0)||
       (memcmp(p,"Tue",3)==0)||(memcmp(p,"Wed",3)==0)||
       (memcmp(p,"Thu",3)==0)||(memcmp(p,"Fri",3)==0)||
       (memcmp(p,"Sat",3)==0)))return -1;
  month=(unsigned)m+1;
  day=(unsigned)(p[8]==' '?0:p[8]-'0')*10u+(unsigned)(p[9]-'0');
  hour=(unsigned)(p[11]-'0')*10u+(unsigned)(p[12]-'0');
  minute=(unsigned)(p[14]-'0')*10u+(unsigned)(p[15]-'0');
  second=(unsigned)(p[17]-'0')*10u+(unsigned)(p[18]-'0');
  for(i=11;i<=18;i++)if(i!=13&&i!=16&&!isdigit((unsigned char)p[i]))return -1;
  for(i=20;i<24;i++)if(!isdigit((unsigned char)p[i]))return -1;
  year=(unsigned)(p[20]-'0')*1000u+(unsigned)(p[21]-'0')*100u+(unsigned)(p[22]-'0')*10u+(unsigned)(p[23]-'0');
  if(snprintf(normalized,sizeof(normalized),"%04u-%02u-%02u %02u:%02u:%02u",year,month,day,hour,minute,second)!=19)return -1;
 } else {
  if(strlen(p)<19)return -1;
  for(i=0;i<19;i++) {
   if(i==4||i==7) { if(p[i]!='-')return -1; }
   else if(i==10) { if(p[i]!=' ')return -1; }
   else if(i==13||i==16) { if(p[i]!=':')return -1; }
   else if(!isdigit((unsigned char)p[i]))return -1;
  }
  {
   const char *tail=p+19;
   while(*tail==' '||*tail=='\t')tail++;
   if(*tail!=']')return -1;
   tail++;while(*tail==' '||*tail=='\t')tail++;
   if(*tail!='\0')return -1;
  }
  memcpy(normalized,p,19);normalized[19]='\0';
  year=(unsigned)(p[0]-'0')*1000u+(unsigned)(p[1]-'0')*100u+(unsigned)(p[2]-'0')*10u+(unsigned)(p[3]-'0');
  month=(unsigned)(p[5]-'0')*10u+(unsigned)(p[6]-'0');
  day=(unsigned)(p[8]-'0')*10u+(unsigned)(p[9]-'0');
  hour=(unsigned)(p[11]-'0')*10u+(unsigned)(p[12]-'0');
  minute=(unsigned)(p[14]-'0')*10u+(unsigned)(p[15]-'0');
  second=(unsigned)(p[17]-'0')*10u+(unsigned)(p[18]-'0');
 }
 if(month<1||month>12||hour>23||minute>59||second>59)return -1;
 days=month==2?28u:((month==4||month==6||month==9||month==11)?30u:31u);
 if(month==2&&(year%4u==0u&&(year%100u!=0u||year%400u==0u)))days=29u;
 if(day<1||day>days)return -1;
 memcpy(r->last_active,normalized,sizeof(normalized));r->last_active_present=1;
 return 1;
}
static size_t label_occurrences(const char *line,const char *label) {
 size_t count=0; const char *p=line; size_t n=strlen(label);
 while((p=strstr(p,label))!=NULL){count++;p+=n;}
 return count;
}
static int parse_counters(const char *line,struct pf_rule_record *r) {
 static const char *labels[]={"Evaluations:","Packets:","Bytes:","States:","State Creations:"};
 enum { COUNTER_EVALUATIONS=1u, COUNTER_PACKETS=2u, COUNTER_BYTES=4u,
        COUNTER_STATES=8u, COUNTER_STATE_CREATIONS=16u };
 uint64_t e=0,p=0,b=0,s=0,c=0; int found=0,rc; unsigned seen=0; size_t i;
 rc=number_after(line,labels[0],&e); if(rc<0)return -1; if(rc>0){found=1;seen|=COUNTER_EVALUATIONS;}
 rc=number_after(line,labels[1],&p); if(rc<0)return -1; if(rc>0){found=1;seen|=COUNTER_PACKETS;}
 rc=number_after(line,labels[2],&b); if(rc<0)return -1; if(rc>0){found=1;seen|=COUNTER_BYTES;}
 rc=number_after(line,labels[3],&s); if(rc<0)return -1; if(rc>0){found=1;seen|=COUNTER_STATES;}
 rc=number_after(line,labels[4],&c); if(rc<0)return -1; if(rc>0){found=1;seen|=COUNTER_STATE_CREATIONS;}
 for(i=0;i<sizeof(labels)/sizeof(labels[0]);i++)
  if(label_occurrences(line,labels[i])>1)return -1;
 if(seen) {
  if(!found||!strchr(line,']')||(r->counter_fields_present&seen)!=0)return -1;
  if(seen&COUNTER_EVALUATIONS)r->evaluations=e;
  if(seen&COUNTER_PACKETS)r->packets=p;
  if(seen&COUNTER_BYTES)r->bytes=b;
  if(seen&COUNTER_STATES)r->states=s;
  if(seen&COUNTER_STATE_CREATIONS)r->state_creations=c;
  r->counter_fields_present|=seen;
  r->counters_present=1;
 } else if(strstr(line,"Evaluations:")||strstr(line,"Packets:")||
           strstr(line,"Bytes:")||strstr(line,"States:")||
           strstr(line,"State Creations:")) return -1;
 return 0;
}
int pf_rules_parse_verbose(const char *output,size_t length,struct pf_rules_report *report) {
 size_t pos=0; struct pf_rule_record *current=NULL; int ignored_current=0;
 if(!report||(length&&!output)||length>PF_RULES_MAX_BYTES)return -1;
 memset(report,0,sizeof(*report)); if(!length)return 0;
 while(pos<length) {
  size_t start=pos,n; char line[PF_RULE_TEXT_MAX+64]; unsigned num=0; const char *body=NULL; int hr;
  while(pos<length&&output[pos]!='\n'){if(output[pos]=='\0')return -1;pos++;}
  if(pos==length)return -1;
  n=pos-start; pos++; if(n&&output[start+n-1]=='\r')n--;
  if(!n)continue; if(n>=sizeof(line))return -1;
  memcpy(line,output+start,n);line[n]='\0';
  if(strcmp(line,"No ALTQ support in kernel")==0 || strcmp(line,"ALTQ related functions disabled")==0) { report->ignored_preamble_lines++; continue; }
  hr=header(line,&num,&body); if(hr<0)return -1;
  if(hr>0) {
   struct pf_rule_record parsed; int rc; memset(&parsed,0,sizeof(parsed)); parsed.number=num;
   rc=parse_body(body,&parsed,report);current=NULL;ignored_current=0;if(rc<0)return -1;
   if(rc>0){report->ignored_non_filter_rules++;ignored_current=1;continue;}
   if(report->rule_count>=PF_RULES_MAX)return -1;
   current=&report->rules[report->rule_count++];*current=parsed;
   if(current->action==PF_RULE_ACTION_PASS) {
    report->pass_rules++;
    if(current->quick)report->quick_pass_rules++;
    if(current->direction==PF_RULE_DIRECTION_OUT&&current->source_any&&current->destination_any)report->broad_outbound_pass_rules++;
    if(current->direction==PF_RULE_DIRECTION_IN&&current->source_any&&current->has_port) {
     report->inbound_any_source_service_rules++;
     if(current->port_number==2222)report->inbound_any_source_ssh_pass_rules++;
    }
   } else {
    report->block_rules++;
    if(current->quick)report->quick_block_rules++;
    if(current->logged)report->logged_block_rules++; else report->unlogged_block_rules++;
    if(current->direction==PF_RULE_DIRECTION_IN&&current->source_table[0]!='\0'&&!current->source_negated) {
     if(current->family==PF_RULE_FAMILY_INET) {
      report->ipv4_inbound_table_block_rules++;
      if(current->table_empty)report->empty_ipv4_inbound_table_block_rules++;
     } else if(current->family==PF_RULE_FAMILY_INET6)report->ipv6_inbound_table_block_rules++;
    }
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
   if(!metadata_line_valid(counter_line)) return -1;
   if(ignored_current) continue;
   if(strstr(counter_line,"Last Active Time:")) {
    if(current&&parse_last_active(counter_line,current)<0)return -1;
    continue;
   }
   has_packets=strstr(counter_line,"Packets:")!=NULL;
   if(current) {
    if(parse_counters(counter_line,current)!=0)return -1;
    if(has_packets) {
     uint64_t *total=current->action==PF_RULE_ACTION_PASS?
         &report->pass_packets:&report->block_packets;
     if(UINT64_MAX-*total<current->packets)return -1;
     *total+=current->packets;
    }
   } else if(!strstr(counter_line,"Evaluations:")&&!strstr(counter_line,"Packets:")&&!strstr(counter_line,"Bytes:")&&!strstr(counter_line,"States:")&&!strstr(counter_line,"State Creations:")) return -1;
  }
 }
 return 0;
}
static int name_in_list(const char names[PF_TABLES_MAX][PF_TABLE_NAME_MAX],size_t count,const char *name) {
 size_t i;for(i=0;i<count;i++)if(strcmp(names[i],name)==0)return 1;return 0;
}
int pf_rules_analyze_tables(const char *table_output,size_t length,
    const struct pf_rules_report *rules,struct pf_table_inventory *inventory) {
 size_t pos=0,i;
 if(!rules||!inventory||(length&&!table_output)||length>PF_RULES_MAX_BYTES)return -1;
 memset(inventory,0,sizeof(*inventory));
 while(pos<length) {
  size_t start=pos,n;char name[PF_TABLE_NAME_MAX];
  while(pos<length&&table_output[pos]!='\n'){if(table_output[pos]=='\0')return -1;pos++;}
  if(pos==length)return -1;
  n=pos-start;pos++;if(n&&table_output[start+n-1]=='\r')n--;
  while(n&&isspace((unsigned char)table_output[start])){start++;n--;}
  while(n&&isspace((unsigned char)table_output[start+n-1]))n--;
  if(!n)continue;
  if(n>=sizeof(name))return -1;
  memcpy(name,table_output+start,n);name[n]='\0';
  for(i=0;i<n;i++)if(!valid_table_name_char((unsigned char)name[i]))return -1;
  if(add_name(inventory->declared_tables,&inventory->declared_table_count,name)!=0)return -1;
 }
 for(i=0;i<rules->referenced_table_count;i++) {
  const char *name=rules->referenced_tables[i];
  if(!name_in_list(inventory->declared_tables,inventory->declared_table_count,name))
   if(add_name(inventory->missing_tables,&inventory->missing_table_count,name)!=0)return -1;
 }
 for(i=0;i<inventory->declared_table_count;i++) {
  const char *name=inventory->declared_tables[i];
  if(!name_in_list(rules->referenced_tables,rules->referenced_table_count,name))
   if(add_name(inventory->unreferenced_tables,&inventory->unreferenced_table_count,name)!=0)return -1;
 }
 return 0;
}

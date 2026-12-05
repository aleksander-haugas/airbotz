#include "integrity_db.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <openssl/evp.h>

#define DB_HEADER_V2_SIZE 96U
#define DB_HEADER_SIZE 104U
#define DB_MAX_PAYLOAD (64U * 1024U * 1024U)
#define DB_MAX_ROOTS 32U

static const unsigned char db_magic[8] = {'A','B','I','N','T','G','0','1'};

static void put16(unsigned char *p, uint16_t v)
{ p[0]=(unsigned char)(v>>8); p[1]=(unsigned char)v; }
static void put32(unsigned char *p, uint32_t v)
{ p[0]=(unsigned char)(v>>24); p[1]=(unsigned char)(v>>16); p[2]=(unsigned char)(v>>8); p[3]=(unsigned char)v; }
static void put64(unsigned char *p, uint64_t v)
{ int i; for(i=7;i>=0;i--){p[i]=(unsigned char)v;v>>=8;} }
static uint16_t get16(const unsigned char *p)
{ return (uint16_t)(((uint16_t)p[0]<<8)|p[1]); }
static uint32_t get32(const unsigned char *p)
{ return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
static uint64_t get64(const unsigned char *p)
{ uint64_t v=0; int i; for(i=0;i<8;i++) v=(v<<8)|p[i]; return v; }

static int
valid_name(const char *name)
{
    size_t i, n;
    if (!name || !(n=strlen(name)) || n>100 ||
        strcmp(name,".")==0 || strcmp(name,"..")==0)
        return 0;
    for(i=0;i<n;i++) {
        unsigned char ch=(unsigned char)name[i];
        if (!((ch>='a'&&ch<='z')||(ch>='A'&&ch<='Z')||
              (ch>='0'&&ch<='9')||ch=='.'||ch=='_'||ch=='-'))
            return 0;
    }
    return 1;
}

static int
valid_path(const char *path, size_t *length)
{
    size_t i, n, component=0;
    if (!path || !(n=strlen(path)) || n>=INTEGRITY_DB_PATH_SIZE ||
        path[0]=='/' || path[n-1]=='/')
        return 0;
    for(i=0;i<=n;i++) {
        unsigned char ch=(unsigned char)path[i];
        if(ch=='/' || ch=='\0') {
            if(component==0 || (component==1 && path[i-1]=='.') ||
               (component==2 && path[i-2]=='.' && path[i-1]=='.'))
                return 0;
            component=0;
        } else {
            if(ch<0x20 || ch==0x7f || ch=='\\')
                return 0;
            component++;
        }
    }
    if(length) *length=n;
    return 1;
}

static int
trusted_dir(int dirfd, uid_t owner)
{
    struct stat st;
    if(fstat(dirfd,&st)!=0) return -1;
    if(!S_ISDIR(st.st_mode) || st.st_uid!=owner ||
       (st.st_mode & 0022)!=0) { errno=EPERM; return -1; }
    return 0;
}

static int
valid_existing(int dirfd,const char *name,uid_t owner)
{
    struct stat st;
    if(fstatat(dirfd,name,&st,AT_SYMLINK_NOFOLLOW)!=0)
        return errno==ENOENT ? 0 : -1;
    if(!S_ISREG(st.st_mode)||st.st_uid!=owner||st.st_nlink!=1||
       (st.st_mode & 0077)!=0) { errno=EPERM; return -1; }
    return 0;
}

static int
write_all(int fd,const unsigned char *p,size_t n)
{
    while(n) {
        ssize_t w=write(fd,p,n);
        if(w<0) { if(errno==EINTR) continue; return -1; }
        if(w==0) { errno=EIO; return -1; }
        p+=(size_t)w; n-=(size_t)w;
    }
    return 0;
}

static int
read_all(int fd,unsigned char *p,size_t n)
{
    while(n) {
        ssize_t r=read(fd,p,n);
        if(r<0) { if(errno==EINTR) continue; return -1; }
        if(r==0) { errno=EINVAL; return -1; }
        p+=(size_t)r; n-=(size_t)r;
    }
    return 0;
}

static int
make_payload(const struct integrity_entry *entries,size_t count,
             unsigned char **out,size_t *out_len)
{
    size_t i,total=0,off=0;
    unsigned char *p;
    if(count>INTEGRITY_DB_MAX_ENTRIES || (count && !entries)) {
        errno=EINVAL; return -1;
    }
    for(i=0;i<count;i++) {
        size_t n;
        if(!valid_path(entries[i].path,&n) ||
           entries[i].type<INTEGRITY_OBJECT_REGULAR ||
           entries[i].type>INTEGRITY_OBJECT_OTHER) {
            errno=EINVAL; return -1;
        }
        if(total>DB_MAX_PAYLOAD-(2+n+64)) { errno=EFBIG; return -1; }
        total+=2+n+64;
    }
    p=malloc(total ? total : 1);
    if(!p) return -1;
    for(i=0;i<count;i++) {
        size_t n=strlen(entries[i].path);
        put16(p+off,(uint16_t)n); off+=2;
        memcpy(p+off,entries[i].path,n); off+=n;
        put32(p+off,entries[i].type); off+=4;
        put64(p+off,entries[i].uid); off+=8;
        put64(p+off,entries[i].gid); off+=8;
        put32(p+off,entries[i].mode); off+=4;
        put64(p+off,entries[i].size); off+=8;
        memcpy(p+off,entries[i].sha256,32); off+=32;
    }
    *out=p; *out_len=total;
    return 0;
}

static int
integrity_db_store_at(int dirfd,const char *name,uid_t owner,
                      const struct integrity_db_profile *profile,
                      const struct integrity_entry *entries,size_t count,
                      int replace)
{
    unsigned char header[DB_HEADER_SIZE],digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len=0;
    unsigned char *payload=NULL;
    size_t payload_len=0;
    char temp[128];
    int fd=-1,saved;
    if (!valid_name(name) || !profile) {
        errno = EINVAL;
        return -1;
    }
    if (profile->policy_version == 0 || profile->root_count == 0 ||
        profile->root_count > DB_MAX_ROOTS) {
        errno = EINVAL;
        return -1;
    }
    if (trusted_dir(dirfd, owner) != 0 ||
        valid_existing(dirfd, name, owner) != 0)
        return -1;
    if(make_payload(entries,count,&payload,&payload_len)!=0) return -1;
    if(EVP_Digest(payload,payload_len,digest,&digest_len,EVP_sha256(),NULL)!=1||
       digest_len!=32) { free(payload); errno=EIO; return -1; }
    memset(header,0,sizeof(header));
    memcpy(header,db_magic,sizeof(db_magic));
    if (profile->generation == 0) { free(payload); errno=EINVAL; return -1; }
    put32(header+8,3);
    put32(header+12,(uint32_t)count);
    put64(header+16,(uint64_t)payload_len);
    memcpy(header+24,digest,32);
    put32(header+56,profile->policy_version);
    put32(header+60,profile->root_count);
    memcpy(header+64,profile->policy_sha256,32);
    put64(header+96,profile->generation);
    if(snprintf(temp,sizeof(temp),".%s.tmp.%ld",name,(long)getpid())<0 ||
       strlen(temp)>=sizeof(temp)-1) { free(payload); errno=EINVAL; return -1; }
    fd=openat(dirfd,temp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if(fd<0) { free(payload); return -1; }
    if(fchmod(fd,0600)!=0||write_all(fd,header,sizeof(header))!=0||
       write_all(fd,payload,payload_len)!=0||fsync(fd)!=0) {
        saved=errno; close(fd); unlinkat(dirfd,temp,0); free(payload);
        errno=saved; return -1;
    }
    free(payload);
    if(close(fd)!=0) { saved=errno; unlinkat(dirfd,temp,0); errno=saved; return -1; }
    if (replace) {
        if(renameat(dirfd,temp,dirfd,name)!=0) {
            saved=errno; unlinkat(dirfd,temp,0); errno=saved; return -1;
        }
    } else {
        /* Atomic no-replace publication: a racing init cannot clobber a baseline. */
        if(linkat(dirfd,temp,dirfd,name,0)!=0) {
            saved=errno; unlinkat(dirfd,temp,0); errno=saved; return -1;
        }
        if(unlinkat(dirfd,temp,0)!=0)
            return -1;
    }
    return fsync(dirfd);
}

int
integrity_db_create_at(int dirfd,const char *name,uid_t owner,
                       const struct integrity_db_profile *profile,
                       const struct integrity_entry *entries,size_t count)
{
    return integrity_db_store_at(dirfd,name,owner,profile,entries,count,0);
}

int
integrity_db_write_at(int dirfd,const char *name,uid_t owner,
                      const struct integrity_db_profile *profile,
                      const struct integrity_entry *entries,size_t count)
{
    return integrity_db_store_at(dirfd,name,owner,profile,entries,count,1);
}

int
integrity_db_read_at(int dirfd,const char *name,uid_t owner,
                     struct integrity_db_profile *profile,
                     struct integrity_entry **entries,size_t *count)
{
    unsigned char header[DB_HEADER_SIZE],actual[EVP_MAX_MD_SIZE];
    unsigned int actual_len=0;
    unsigned char *payload=NULL;
    struct integrity_entry *items=NULL;
    struct stat st;
    uint32_t nitems;
    uint64_t plen64;
    size_t plen,off=0,i,header_size;
    uint32_t format_version;
    int fd=-1,saved;
    unsigned char extra;
    if(!profile||!entries||!count||!valid_name(name)||
       trusted_dir(dirfd,owner)!=0)
        return -1;
    memset(profile,0,sizeof(*profile));
    *entries=NULL; *count=0;
    fd=openat(dirfd,name,O_RDONLY|O_NOFOLLOW);
    if(fd<0) return -1;
    if(fstat(fd,&st)!=0||!S_ISREG(st.st_mode)||st.st_uid!=owner||
       st.st_nlink!=1||(st.st_mode & 0077)!=0||
       read_all(fd,header,DB_HEADER_V2_SIZE)!=0) goto fail;
    format_version=get32(header+8);
    header_size = format_version == 2 ? DB_HEADER_V2_SIZE : DB_HEADER_SIZE;
    if (format_version == 3 && read_all(fd,header+DB_HEADER_V2_SIZE,
            DB_HEADER_SIZE-DB_HEADER_V2_SIZE)!=0) goto fail;
    nitems=get32(header+12); plen64=get64(header+16);
    if(memcmp(header,db_magic,8)!=0||(format_version!=2&&format_version!=3)||
       nitems>INTEGRITY_DB_MAX_ENTRIES||plen64>DB_MAX_PAYLOAD||
       plen64>(uint64_t)SIZE_MAX||
       get32(header+56)==0||get32(header+60)==0||
       get32(header+60)>DB_MAX_ROOTS||
       st.st_size!=(off_t)(header_size+(size_t)plen64) ||
       (format_version==3 && get64(header+96)==0)) { errno=EINVAL; goto fail; }
    profile->policy_version=get32(header+56);
    profile->root_count=get32(header+60);
    profile->generation=format_version==2 ? 0 : get64(header+96);
    memcpy(profile->policy_sha256,header+64,32);
    plen=(size_t)plen64;
    payload=malloc(plen?plen:1);
    if(!payload) goto fail;
    if(read_all(fd,payload,plen)!=0) goto fail;
    if(read(fd,&extra,1)!=0) { errno=EINVAL; goto fail; }
    if(EVP_Digest(payload,plen,actual,&actual_len,EVP_sha256(),NULL)!=1||
       actual_len!=32||memcmp(actual,header+24,32)!=0) { errno=EINVAL; goto fail; }
    items=calloc(nitems?nitems:1,sizeof(*items));
    if(!items) goto fail;
    for(i=0;i<nitems;i++) {
        size_t pathlen;
        if(off+2>plen) { errno=EINVAL; goto fail; }
        pathlen=get16(payload+off); off+=2;
        if(pathlen==0||pathlen>=INTEGRITY_DB_PATH_SIZE||
           off+pathlen+64>plen) { errno=EINVAL; goto fail; }
        memcpy(items[i].path,payload+off,pathlen);
        items[i].path[pathlen]='\0'; off+=pathlen;
        if(!valid_path(items[i].path,NULL)) { errno=EINVAL; goto fail; }
        items[i].type=get32(payload+off); off+=4;
        items[i].uid=get64(payload+off); off+=8;
        items[i].gid=get64(payload+off); off+=8;
        items[i].mode=get32(payload+off); off+=4;
        items[i].size=get64(payload+off); off+=8;
        memcpy(items[i].sha256,payload+off,32); off+=32;
        if(items[i].type<INTEGRITY_OBJECT_REGULAR||
           items[i].type>INTEGRITY_OBJECT_OTHER) { errno=EINVAL; goto fail; }
    }
    if(off!=plen) { errno=EINVAL; goto fail; }
    close(fd); free(payload); *entries=items; *count=nitems; return 0;
fail:
    saved=errno; if(fd>=0) close(fd); free(payload); free(items);
    memset(profile, 0, sizeof(*profile));
    errno=saved?saved:EINVAL; return -1;
}

void
integrity_db_free(struct integrity_entry *entries)
{
    free(entries);
}

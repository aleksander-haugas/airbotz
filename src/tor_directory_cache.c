#include "tor_directory_cache.h"

#include "storage.h"

#include <openssl/sha.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define CACHE_HEADER_SIZE 46U
#define CACHE_VERSION 1U

static void put_u16(unsigned char *p, uint16_t v)
{
    p[0] = (unsigned char)(v >> 8); p[1] = (unsigned char)v;
}
static uint16_t get_u16(const unsigned char *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}
static void put_u32(unsigned char *p, uint32_t v)
{
    p[0]=(unsigned char)(v>>24); p[1]=(unsigned char)(v>>16);
    p[2]=(unsigned char)(v>>8); p[3]=(unsigned char)v;
}
static uint32_t get_u32(const unsigned char *p)
{
    return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|
        ((uint32_t)p[2]<<8)|(uint32_t)p[3];
}
static int valid_last_modified(const char *s)
{
    size_t i, n;
    if (!s) return 0;
    n = strnlen(s, TOR_DIRECTORY_LAST_MODIFIED_MAX);
    if (n == 0 || n >= TOR_DIRECTORY_LAST_MODIFIED_MAX) return 0;
    for (i=0;i<n;i++) {
        unsigned char ch=(unsigned char)s[i];
        if (!((ch>='A'&&ch<='Z')||(ch>='a'&&ch<='z')||
            (ch>='0'&&ch<='9')||ch==','||ch==' '||ch==':'||ch=='-'))
            return 0;
    }
    return 1;
}
static int validate_document(const void *json, size_t length)
{
    struct tor_directory_address *items;
    size_t count=0;
    int rc;
    items=calloc(TOR_DIRECTORY_MAX_ADDRESSES,sizeof(*items));
    if (!items) return -1;
    rc=tor_directory_parse(json,length,items,TOR_DIRECTORY_MAX_ADDRESSES,&count);
    free(items);
    return rc==0 && count>0 ? 0 : -1;
}

int
tor_directory_cache_save(const void *json, size_t json_length,
    const char *last_modified)
{
    unsigned char *blob;
    size_t lm_length, total;
    int rc;
    if (!json || json_length==0 || json_length>TOR_DIRECTORY_JSON_MAX_BYTES ||
        json_length>UINT32_MAX || !valid_last_modified(last_modified) ||
        validate_document(json,json_length)!=0)
        return -1;
    lm_length=strlen(last_modified);
    total=CACHE_HEADER_SIZE+lm_length+json_length;
    if (total>TOR_DIRECTORY_CACHE_MAX_BYTES) return -1;
    blob=malloc(total);
    if (!blob) return -1;
    memcpy(blob,"ATC1",4);
    put_u16(blob+4,CACHE_VERSION);
    put_u16(blob+6,0);
    put_u16(blob+8,(uint16_t)lm_length);
    put_u32(blob+10,(uint32_t)json_length);
    if (!SHA256(json,json_length,blob+14)) { free(blob); return -1; }
    memcpy(blob+CACHE_HEADER_SIZE,last_modified,lm_length);
    memcpy(blob+CACHE_HEADER_SIZE+lm_length,json,json_length);
    rc=storage_save_tor_directory_cache(blob,total);
    free(blob);
    return rc;
}

int
tor_directory_cache_load(void *json, size_t json_capacity, size_t *json_length,
    char *last_modified, size_t last_modified_capacity)
{
    unsigned char *blob, digest[SHA256_DIGEST_LENGTH];
    size_t blob_length=0, lm_length, content_length;
    uint32_t encoded_length;
    int rc;
    if (json_length) *json_length=0;
    if (last_modified && last_modified_capacity) last_modified[0]='\0';
    if (!json || !json_length || !last_modified ||
        last_modified_capacity<TOR_DIRECTORY_LAST_MODIFIED_MAX ||
        json_capacity==0) return -1;
    blob=malloc(TOR_DIRECTORY_CACHE_MAX_BYTES);
    if (!blob) return -1;
    rc=storage_load_tor_directory_cache_optional(blob,
        TOR_DIRECTORY_CACHE_MAX_BYTES,&blob_length);
    if (rc!=0) { free(blob); return rc; }
    if (blob_length<CACHE_HEADER_SIZE || memcmp(blob,"ATC1",4)!=0 ||
        get_u16(blob+4)!=CACHE_VERSION || get_u16(blob+6)!=0) {
        free(blob); return -1;
    }
    lm_length=get_u16(blob+8);
    encoded_length=get_u32(blob+10);
    content_length=(size_t)encoded_length;
    if (lm_length==0 || lm_length>=TOR_DIRECTORY_LAST_MODIFIED_MAX ||
        content_length==0 || content_length>TOR_DIRECTORY_JSON_MAX_BYTES ||
        content_length>json_capacity ||
        blob_length!=CACHE_HEADER_SIZE+lm_length+content_length) {
        free(blob); return -1;
    }
    memcpy(last_modified,blob+CACHE_HEADER_SIZE,lm_length);
    last_modified[lm_length]='\0';
    if (!valid_last_modified(last_modified) ||
        !SHA256(blob+CACHE_HEADER_SIZE+lm_length,content_length,digest) ||
        memcmp(digest,blob+14,sizeof(digest))!=0 ||
        validate_document(blob+CACHE_HEADER_SIZE+lm_length,content_length)!=0) {
        last_modified[0]='\0'; free(blob); return -1;
    }
    memcpy(json,blob+CACHE_HEADER_SIZE+lm_length,content_length);
    *json_length=content_length;
    free(blob);
    return 0;
}

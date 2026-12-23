#include "tor_directory_cache.h"
#include "storage.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned char saved[STORAGE_TOR_DIRECTORY_CACHE_MAX_BYTES];
static size_t saved_length;
static int saved_present;
int storage_save_tor_directory_cache(const void *data,size_t length)
{
    if (!data || length>sizeof(saved)) return -1;
    memcpy(saved,data,length); saved_length=length; saved_present=1; return 0;
}
int storage_load_tor_directory_cache_optional(void *data,size_t capacity,size_t *length)
{
    if (!saved_present) { *length=0; return 1; }
    if (saved_length>capacity) return -1;
    memcpy(data,saved,saved_length); *length=saved_length; return 0;
}

int main(void)
{
    static const char json[]="{\"relays\":[{\"or_addresses\":[\"8.8.8.8:9001\"],\"exit_addresses\":[\"8.8.8.8\"]}]}";
    char loaded[sizeof(json)], lm[TOR_DIRECTORY_LAST_MODIFIED_MAX];
    size_t length=0;
    if (tor_directory_cache_load(loaded,sizeof(loaded),&length,lm,sizeof(lm))!=1)
        return 1;
    if (tor_directory_cache_save(json,sizeof(json)-1,"Sat, 19 Dec 2026 15:10:22 GMT")!=0)
        return 1;
    if (tor_directory_cache_load(loaded,sizeof(loaded),&length,lm,sizeof(lm))!=0 ||
        length!=sizeof(json)-1 || memcmp(loaded,json,length)!=0 ||
        strcmp(lm,"Sat, 19 Dec 2026 15:10:22 GMT")!=0)
        return 1;
    saved[0]='X';
    if (tor_directory_cache_load(loaded,sizeof(loaded),&length,lm,sizeof(lm))!=-1 ||
        length!=0 || lm[0]!='\0')
        return 1;
    if (tor_directory_cache_save("not-json",8,"Sat, 19 Dec 2026 15:10:22 GMT")==0)
        return 1;
    puts("PASS: Tor directory cache validates Onionoo data, persists Last-Modified and rejects corruption");
    return 0;
}

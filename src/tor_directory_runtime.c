#include "tor_directory_runtime.h"

#include "tor_directory.h"
#include "tor_directory_cache.h"

#include <stdlib.h>
#include <string.h>

static struct tor_directory_address runtime_addresses[TOR_DIRECTORY_MAX_ADDRESSES];
static size_t runtime_address_count;
static char runtime_last_modified[TOR_DIRECTORY_LAST_MODIFIED_MAX];
static int runtime_ready;

int
tor_directory_runtime_init(void)
{
    unsigned char *json;
    size_t json_length = 0;
    int rc;

    runtime_address_count = 0;
    runtime_last_modified[0] = '\0';
    runtime_ready = 0;

    json = malloc(TOR_DIRECTORY_JSON_MAX_BYTES);
    if (!json)
        return -1;
    rc = tor_directory_cache_load(json, TOR_DIRECTORY_JSON_MAX_BYTES,
        &json_length, runtime_last_modified, sizeof(runtime_last_modified));
    if (rc != 0) {
        free(json);
        runtime_last_modified[0] = '\0';
        return rc;
    }

    rc = tor_directory_parse(json, json_length, runtime_addresses,
        TOR_DIRECTORY_MAX_ADDRESSES, &runtime_address_count);
    free(json);
    if (rc != 0 || runtime_address_count == 0) {
        runtime_address_count = 0;
        runtime_last_modified[0] = '\0';
        return -1;
    }
    runtime_ready = 1;
    return 0;
}

void
tor_directory_runtime_shutdown(void)
{
    runtime_ready = 0;
    runtime_address_count = 0;
    runtime_last_modified[0] = '\0';
}

int
tor_directory_runtime_lookup(const char *address, int *is_exit)
{
    if (!runtime_ready)
        return -1;
    return tor_directory_lookup(runtime_addresses, runtime_address_count,
        address, is_exit);
}

size_t
tor_directory_runtime_address_count(void)
{
    return runtime_ready ? runtime_address_count : 0;
}

const char *
tor_directory_runtime_last_modified(void)
{
    return runtime_ready ? runtime_last_modified : "";
}

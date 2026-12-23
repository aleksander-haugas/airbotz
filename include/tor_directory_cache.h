#ifndef AIRBOTZ_TOR_DIRECTORY_CACHE_H
#define AIRBOTZ_TOR_DIRECTORY_CACHE_H

#include <stddef.h>

#include "tor_directory.h"
#include "tor_directory_download.h"

#define TOR_DIRECTORY_CACHE_MAX_BYTES (TOR_DIRECTORY_JSON_MAX_BYTES + 128U)

/* Validates and atomically persists the official Onionoo JSON plus validator. */
int tor_directory_cache_save(const void *json, size_t json_length,
    const char *last_modified);

/* 0 loaded, 1 absent, -1 corrupt/inaccessible. Outputs are empty on failure. */
int tor_directory_cache_load(void *json, size_t json_capacity,
    size_t *json_length, char *last_modified, size_t last_modified_capacity);

#endif

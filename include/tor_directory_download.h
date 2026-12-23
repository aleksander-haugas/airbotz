#ifndef AIRBOTZ_TOR_DIRECTORY_DOWNLOAD_H
#define AIRBOTZ_TOR_DIRECTORY_DOWNLOAD_H

#include <stddef.h>

#include "tor_directory.h"

#define TOR_DIRECTORY_URL "https://onionoo.torproject.org/details?type=relay&running=true&fields=nickname,fingerprint,or_addresses,exit_addresses,last_seen,flags"
#define TOR_DIRECTORY_LAST_MODIFIED_MAX 64U
#define TOR_DIRECTORY_CONNECT_TIMEOUT_SECONDS 10L
#define TOR_DIRECTORY_TIMEOUT_SECONDS 90L

enum tor_directory_download_result {
    TOR_DIRECTORY_DOWNLOAD_INVALID = -1,
    TOR_DIRECTORY_DOWNLOAD_RETRY = -2,
    TOR_DIRECTORY_DOWNLOAD_NOT_MODIFIED = 0,
    TOR_DIRECTORY_DOWNLOAD_SUCCESS = 1
};

/*
 * Fetch the official Tor Project Onionoo relay directory.
 * The caller owns the bounded output buffer. A 304 response preserves the
 * caller's existing cached document and returns NOT_MODIFIED.
 */
enum tor_directory_download_result tor_directory_download_https(
    const char *last_modified, void *output, size_t output_capacity,
    size_t *output_length, char *new_last_modified,
    size_t last_modified_capacity);

#endif

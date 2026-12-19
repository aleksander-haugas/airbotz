#include "tor_directory_download.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int
live_test(void)
{
    unsigned char *json;
    struct tor_directory_address *addresses;
    size_t json_length = 0, address_count = 0;
    char last_modified[TOR_DIRECTORY_LAST_MODIFIED_MAX];
    enum tor_directory_download_result result;
    int rc = 1;

    json = malloc(TOR_DIRECTORY_JSON_MAX_BYTES);
    addresses = calloc(TOR_DIRECTORY_MAX_ADDRESSES, sizeof(*addresses));
    if (!json || !addresses) {
        fprintf(stderr, "LIVE_ERROR=allocation_failed\n");
        goto done;
    }
    memset(last_modified, 0, sizeof(last_modified));
    result = tor_directory_download_https(NULL, json,
        TOR_DIRECTORY_JSON_MAX_BYTES, &json_length, last_modified,
        sizeof(last_modified));
    if (result != TOR_DIRECTORY_DOWNLOAD_SUCCESS) {
        fprintf(stderr, "LIVE_ERROR=download_result_%d\n", (int)result);
        goto done;
    }
    if (tor_directory_parse(json, json_length, addresses,
            TOR_DIRECTORY_MAX_ADDRESSES, &address_count) != 0 ||
        address_count == 0) {
        fprintf(stderr, "LIVE_ERROR=invalid_onionoo_document\n");
        goto done;
    }
    printf("LIVE_DOWNLOAD=SUCCESS bytes=%zu addresses=%zu last_modified=%s\n",
        json_length, address_count,
        last_modified[0] ? last_modified : "unavailable");
    rc = 0;
done:
    free(addresses);
    free(json);
    return rc;
}

int
main(int argc, char **argv)
{
    unsigned char output[32];
    size_t output_length = 99;
    char last_modified[TOR_DIRECTORY_LAST_MODIFIED_MAX];

    if (argc == 2 && strcmp(argv[1], "--live") == 0)
        return live_test();
    if (argc != 1)
        return 2;

    memset(output, 0xa5, sizeof(output));
    memset(last_modified, 0, sizeof(last_modified));
    if (tor_directory_download_https("Wed, 21 Oct 2015 07:28:00 GMT\n",
            output, sizeof(output), &output_length, last_modified,
            sizeof(last_modified)) != TOR_DIRECTORY_DOWNLOAD_INVALID)
        return 1;
    if (output_length != 0)
        return 1;
    if (tor_directory_download_https(NULL, output,
            TOR_DIRECTORY_JSON_MAX_BYTES + 1U, &output_length,
            last_modified, sizeof(last_modified)) !=
            TOR_DIRECTORY_DOWNLOAD_INVALID)
        return 1;
    if (tor_directory_download_https(NULL, output, sizeof(output),
            NULL, last_modified, sizeof(last_modified)) !=
            TOR_DIRECTORY_DOWNLOAD_INVALID)
        return 1;
    puts("PASS: Onionoo downloader rejects invalid conditional metadata and unsafe buffer limits");
    return 0;
}

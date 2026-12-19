#include "tor_directory_download.h"

#include <stdio.h>
#include <string.h>

int
main(void)
{
    unsigned char output[32];
    size_t output_length = 99;
    char last_modified[TOR_DIRECTORY_LAST_MODIFIED_MAX];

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

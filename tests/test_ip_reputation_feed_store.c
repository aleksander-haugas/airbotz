#include "storage.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int
main(void)
{
    char directory[] = "/tmp/airbotz-feed-store.XXXXXX";
    const char first[] = "192.0.2.0/24\n2001:db8::/32\n";
    const char second[] = "198.51.100.0/24\n";
    char loaded[128];
    size_t length = 0;
    struct stat st;

    assert(mkdtemp(directory) != NULL);
    assert(rmdir(directory) == 0);
    assert(storage_init(directory) == 0);

    assert(storage_save_ip_reputation_feed_snapshot("test_feed",
        first, sizeof(first) - 1) == 0);
    assert(storage_load_ip_reputation_feed_snapshot("test_feed",
        loaded, sizeof(loaded), &length) == 0);
    assert(length == sizeof(first) - 1);
    assert(memcmp(loaded, first, length) == 0);

    storage_test_fail_stage(STORAGE_TEST_FAIL_RENAME);
    assert(storage_save_ip_reputation_feed_snapshot("test_feed",
        second, sizeof(second) - 1) == -1);
    storage_test_fail_stage(STORAGE_TEST_FAIL_NONE);

    memset(loaded, 0, sizeof(loaded));
    length = 0;
    assert(storage_load_ip_reputation_feed_snapshot("test_feed",
        loaded, sizeof(loaded), &length) == 0);
    assert(length == sizeof(first) - 1);
    assert(memcmp(loaded, first, length) == 0);

    assert(storage_save_ip_reputation_feed_snapshot("../bad",
        first, sizeof(first) - 1) == -1);
    assert(storage_save_ip_reputation_feed_snapshot("empty",
        first, 0) == -1);
    assert(storage_load_ip_reputation_feed_snapshot("missing",
        loaded, sizeof(loaded), &length) == -1);
    assert(storage_load_ip_reputation_feed_snapshot("test_feed",
        loaded, 1, &length) == -1);

    {
        char path[512];
        assert(snprintf(path, sizeof(path), "%s/ip_feed_test_feed.snapshot",
                        directory) < (int)sizeof(path));
        assert(stat(path, &st) == 0);
        assert((st.st_mode & 0777) == 0600);
    }

    assert(storage_shutdown() == 0);
    puts("PASS: bounded feed snapshots, atomic replacement, failure preservation and permissions");
    return 0;
}

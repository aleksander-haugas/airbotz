#define _POSIX_C_SOURCE 200809L
#include "provider_secrets.h"

#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#define CHECK(x, message) do { if (!(x)) { fprintf(stderr, "FAIL: %s (errno=%d)\n", message, errno); return 1; } } while (0)

int
main(void)
{
    char directory[] = "/tmp/airbotz-provider-secrets.XXXXXX";
    char path[512], linkpath[512];
    struct provider_secrets input, loaded;
    struct stat st;
    int fd;

    CHECK(mkdtemp(directory) != NULL, "create isolated directory");
    CHECK(snprintf(path, sizeof(path), "%s/provider-secrets.conf", directory) <
          (int)sizeof(path), "build store path");
    CHECK(snprintf(linkpath, sizeof(linkpath), "%s/provider-secrets-link", directory) <
          (int)sizeof(linkpath), "build symlink path");

    CHECK(provider_secrets_load(path, &loaded) == 1,
          "missing store is reported as unconfigured");
    memset(&input, 0, sizeof(input));
    snprintf(input.abuseipdb, sizeof(input.abuseipdb), "%s",
             "abuse-test-key_123");
    snprintf(input.spamhaus_dqs, sizeof(input.spamhaus_dqs), "%s",
             "dqs-test.key-456");
    CHECK(provider_secrets_save(path, &input) == 0,
          "save both provider credentials");
    CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600 &&
          st.st_uid == geteuid(), "store is owner-only");
    CHECK(provider_secrets_load(path, &loaded) == 0,
          "load valid store");
    CHECK(strcmp(loaded.abuseipdb, input.abuseipdb) == 0 &&
          strcmp(loaded.spamhaus_dqs, input.spamhaus_dqs) == 0,
          "round-trip preserves both credentials");

    CHECK(provider_secrets_clear(path, &loaded, "spamhaus") == 0,
          "clear one provider");
    CHECK(provider_secrets_load(path, &loaded) == 0 &&
          loaded.spamhaus_dqs[0] == '\0' &&
          strcmp(loaded.abuseipdb, input.abuseipdb) == 0,
          "clearing one provider preserves the other");

    CHECK(!provider_secrets_validate_value("bad key"),
          "reject whitespace in credentials");
    CHECK(!provider_secrets_validate_value("bad\nkey"),
          "reject line breaks in credentials");
    CHECK(provider_secrets_validate_value("aB9+/=_-."),
          "accept printable API-key characters");

    CHECK(symlink(path, linkpath) == 0, "create symlink fixture");
    CHECK(provider_secrets_load(linkpath, &loaded) == -1,
          "reject symlinked store path");
    CHECK(unlink(linkpath) == 0, "remove symlink fixture");

    fd = open(path, O_WRONLY | O_TRUNC);
    CHECK(fd >= 0, "open store for corruption fixture");
    CHECK(write(fd, "not-a-valid-store\n", 18) == 18,
          "write corrupt fixture");
    CHECK(close(fd) == 0, "close corrupt fixture");
    CHECK(provider_secrets_load(path, &loaded) == -1,
          "reject malformed store");

    CHECK(unlink(path) == 0, "remove test store");
    CHECK(rmdir(directory) == 0, "remove isolated directory");
    puts("PASS: provider credential store permissions, atomic persistence, validation, selective clearing and symlink rejection");
    return 0;
}

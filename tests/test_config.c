#include "config.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>

static int
load_text(const void *data, size_t length, struct ab_config *cfg)
{
    char path[] = "/tmp/airbotz-config.XXXXXX";
    const char *p = data;
    size_t written = 0;
    int fd, rc;

    fd = mkstemp(path);
    if (fd < 0)
        return -2;
    while (written < length) {
        ssize_t n = write(fd, p + written, length - written);
        if (n <= 0) {
            close(fd);
            unlink(path);
            return -2;
        }
        written += (size_t)n;
    }
    if (close(fd) != 0) {
        unlink(path);
        return -2;
    }
    rc = config_load(path, cfg);
    if (unlink(path) != 0)
        return -2;
    return rc;
}

int
main(void)
{
    static const char valid[] =
        "ssh_log=/tmp/auth.log\n"
        "log_file=/tmp/airbotz.log\n"
        "storage_dir=/tmp/airbotz-data\n"
        "socket_path=/tmp/airbotz.sock\n"
        "pf_temp_table=airbotz_temp\n"
        "pf_perm_table=airbotz_perm\n"
        "poll_interval=60\n"
        "enable_pf=false";
    static const char *const duplicates[] = {
        "ssh_log=/tmp/a\nssh_log=/tmp/b\n",
        "log_file=/tmp/a\nlog_file=/tmp/b\n",
        "storage_dir=/tmp/a\nstorage_dir=/tmp/b\n",
        "socket_path=/tmp/a\nsocket_path=/tmp/b\n",
        "pf_temp_table=airbotz_a\npf_temp_table=airbotz_b\n",
        "pf_perm_table=airbotz_a\npf_perm_table=airbotz_b\n",
        "poll_interval=2\npoll_interval=3\n",
        "enable_pf=true\nenable_pf=false\n"
    };
    struct ab_config cfg;
    char oversized[1100];
    size_t i;

    /* Empty configuration preserves documented defaults. */
    assert(load_text("", 0, &cfg) == 0);
    assert(strcmp(cfg.ssh_log, "/var/log/auth.log") == 0);
    assert(strcmp(cfg.log_file, "/var/log/airbotz.log") == 0);
    assert(strcmp(cfg.storage_dir, "/var/db/airbotz") == 0);
    assert(strcmp(cfg.socket_path, "/var/run/airbotz.sock") == 0);
    assert(strcmp(cfg.pf_temp_table, "airbotz_temp") == 0);
    assert(strcmp(cfg.pf_perm_table, "airbotz_perm") == 0);
    assert(cfg.poll_interval == 1 && cfg.enable_pf == 1);

    /* A complete configuration may end at EOF without a newline. */
    assert(load_text(valid, sizeof(valid) - 1, &cfg) == 0);
    assert(strcmp(cfg.ssh_log, "/tmp/auth.log") == 0);
    assert(strcmp(cfg.log_file, "/tmp/airbotz.log") == 0);
    assert(strcmp(cfg.storage_dir, "/tmp/airbotz-data") == 0);
    assert(strcmp(cfg.socket_path, "/tmp/airbotz.sock") == 0);
    assert(strcmp(cfg.pf_temp_table, "airbotz_temp") == 0);
    assert(strcmp(cfg.pf_perm_table, "airbotz_perm") == 0);
    assert(cfg.poll_interval == 60 && cfg.enable_pf == 0);

    for (i = 0; i < sizeof(duplicates) / sizeof(duplicates[0]); i++)
        assert(load_text(duplicates[i], strlen(duplicates[i]), &cfg) == -1);

    assert(load_text("unknown_key=value\n", sizeof("unknown_key=value\n") - 1,
                     &cfg) == -1);
    assert(load_text("poll_interval=0\n", sizeof("poll_interval=0\n") - 1,
                     &cfg) == -1);
    assert(load_text("poll_interval=61\n", sizeof("poll_interval=61\n") - 1,
                     &cfg) == -1);
    assert(load_text("storage_dir=relative\n",
                     sizeof("storage_dir=relative\n") - 1, &cfg) == -1);

    /* A long comment used to be split into harmless-looking fragments. */
    memset(oversized, '#', sizeof(oversized));
    oversized[sizeof(oversized) - 1] = '\n';
    assert(load_text(oversized, sizeof(oversized), &cfg) == -1);

    puts("PASS: configuration defaults, duplicate keys, line bounds and basic validation");
    return 0;
}

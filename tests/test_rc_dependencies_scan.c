#include "rc_dependencies_scan.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void
check(int condition, const char *message)
{
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", message);
        exit(1);
    }
}

static void
write_file(const char *path, const char *content)
{
    FILE *file = fopen(path, "w");
    check(file != NULL, "fixture file opens");
    check(fputs(content, file) >= 0, "fixture content writes");
    check(fclose(file) == 0, "fixture file closes");
    check(chmod(path, 0555) == 0, "fixture permissions set");
}

int
main(void)
{
    char root[] = "/tmp/airbotz-rc-deps.XXXXXX";
    char system_dir[256], local_dir[256], path[512], link_path[512];
    struct rc_dependency_service services[8];
    size_t count = 0;

    check(mkdtemp(root) != NULL, "temporary root created");
    (void)snprintf(system_dir, sizeof(system_dir), "%s/system", root);
    (void)snprintf(local_dir, sizeof(local_dir), "%s/local", root);
    check(mkdir(system_dir, 0700) == 0, "system fixture directory created");
    check(mkdir(local_dir, 0700) == 0, "local fixture directory created");

    (void)snprintf(path, sizeof(path), "%s/netif", system_dir);
    write_file(path, "#!/bin/sh\n# REQUIRE: NETWORKING\n# KEYWORD: nojail\n");
    (void)snprintf(path, sizeof(path), "%s/appsvc", local_dir);
    write_file(path, "#!/bin/sh\n# REQUIRE: netif DAEMON\n# BEFORE: LOGIN\n");
    (void)snprintf(path, sizeof(path), "%s/plain", system_dir);
    write_file(path, "#!/bin/sh\n# ordinary comment\n");
    (void)snprintf(link_path, sizeof(link_path), "%s/linksvc", system_dir);
    check(symlink(path, link_path) == 0, "symlink fixture created");

    check(rc_dependencies_scan(system_dir, local_dir, services, 8, &count) == 0,
          "bounded rc.d scan succeeds");
    check(count == 3, "all regular scripts are returned, including those without metadata");
    check(strcmp(services[0].name, "netif") == 0 &&
          strcmp(services[0].origin, "system") == 0 &&
          services[0].metadata.require_count == 1 &&
          strcmp(services[0].metadata.require[0], "NETWORKING") == 0,
          "system script metadata and origin captured");
    check(strcmp(services[1].name, "plain") == 0 &&
          services[1].metadata.require_count == 0 &&
          services[1].metadata.before_count == 0 &&
          services[1].metadata.keyword_count == 0,
          "script without declarations is explicitly retained");
    check(strcmp(services[2].name, "appsvc") == 0 &&
          strcmp(services[2].origin, "third_party") == 0 &&
          services[2].metadata.require_count == 2 &&
          services[2].metadata.before_count == 1,
          "third-party script metadata captured");

    check(rc_dependencies_scan(system_dir, "/path/that/does/not/exist",
              services, 8, &count) == 0 && count == 2,
          "missing optional local directory tolerated");
    check(rc_dependencies_scan(system_dir, local_dir, services, 1, &count) != 0,
          "capacity overflow fails closed");

    (void)snprintf(path, sizeof(path), "%s/netif", system_dir);
    (void)chmod(path, 0644);
    (void)unlink(path);
    (void)snprintf(path, sizeof(path), "%s/plain", system_dir);
    (void)chmod(path, 0644);
    (void)unlink(path);
    (void)unlink(link_path);
    (void)snprintf(path, sizeof(path), "%s/appsvc", local_dir);
    (void)chmod(path, 0644);
    (void)unlink(path);
    (void)rmdir(system_dir);
    (void)rmdir(local_dir);
    (void)rmdir(root);

    puts("PASS: safe rc.d dependency metadata discovery");
    return 0;
}

#include "rc_dependencies.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void
check(int condition, const char *message)
{
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", message);
        exit(1);
    }
}

int
main(void)
{
    static const char script[] =
        "#!/bin/sh\n"
        "# PROVIDE: sample\n"
        "# REQUIRE: LOGIN NETWORKING\n"
        "# REQUIRE: NETWORKING SERVERS # repeated token\n"
        "# BEFORE: securelevel\n"
        "# KEYWORD: nojail shutdown\n"
        "name=sample\n"
        "echo '# REQUIRE: must_not_be_seen'\n";
    static const char empty_script[] =
        "#!/bin/sh\n"
        "# this is an ordinary comment\n"
        "name=plain\n";
    static const char malformed[] = "# REQUIRE: valid bad/token\n";
    struct rc_dependency_metadata metadata;

    check(rc_dependencies_parse(script, sizeof(script) - 1, &metadata) == 0,
          "valid rcorder metadata parses");
    check(metadata.require_count == 3 &&
          strcmp(metadata.require[0], "LOGIN") == 0 &&
          strcmp(metadata.require[1], "NETWORKING") == 0 &&
          strcmp(metadata.require[2], "SERVERS") == 0,
          "REQUIRE directives merge and deduplicate tokens");
    check(metadata.before_count == 1 &&
          strcmp(metadata.before[0], "securelevel") == 0,
          "BEFORE relation parsed");
    check(metadata.keyword_count == 2 &&
          strcmp(metadata.keyword[0], "nojail") == 0 &&
          strcmp(metadata.keyword[1], "shutdown") == 0,
          "KEYWORD metadata parsed");
    check(rc_dependencies_parse(empty_script, sizeof(empty_script) - 1,
                                &metadata) == 0 &&
          metadata.require_count == 0 && metadata.before_count == 0 &&
          metadata.keyword_count == 0,
          "scripts without rcorder metadata produce empty result");
    check(rc_dependencies_parse(malformed, sizeof(malformed) - 1,
                                &metadata) != 0,
          "malformed dependency token rejected");
    check(metadata.require_count == 0 && metadata.before_count == 0 &&
          metadata.keyword_count == 0,
          "failed parse clears partial metadata");
    check(rc_dependencies_parse(NULL, 0, &metadata) != 0,
          "null input rejected");

    puts("PASS: rc.d dependency metadata parser");
    return 0;
}

#ifndef AIRBOTZ_RC_DEPENDENCIES_H
#define AIRBOTZ_RC_DEPENDENCIES_H

#include <stddef.h>

#define RC_DEPENDENCY_TOKEN_MAX 64
#define RC_DEPENDENCY_LIST_MAX 64

struct rc_dependency_metadata {
    size_t require_count;
    size_t before_count;
    size_t keyword_count;
    char require[RC_DEPENDENCY_LIST_MAX][RC_DEPENDENCY_TOKEN_MAX];
    char before[RC_DEPENDENCY_LIST_MAX][RC_DEPENDENCY_TOKEN_MAX];
    char keyword[RC_DEPENDENCY_LIST_MAX][RC_DEPENDENCY_TOKEN_MAX];
};

/*
 * Parse rcorder metadata from script text without executing the script.
 * Recognizes comment directives REQUIRE, BEFORE and KEYWORD. Returns zero
 * on success; malformed tokens or bounded-capacity overflow return -1.
 */
int rc_dependencies_parse(const char *text, size_t length,
                          struct rc_dependency_metadata *metadata);

#endif

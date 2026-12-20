#include "rc_dependencies.h"

#include <ctype.h>
#include <string.h>

#define RC_DEPENDENCY_INPUT_MAX 65536U

static int
valid_token(const char *token, size_t length)
{
    size_t i;

    if (length == 0 || length >= RC_DEPENDENCY_TOKEN_MAX)
        return 0;
    for (i = 0; i < length; i++) {
        unsigned char c = (unsigned char)token[i];
        if (!isalnum(c) && c != '_' && c != '.' && c != '-')
            return 0;
    }
    return 1;
}

static int
append_token(char list[RC_DEPENDENCY_LIST_MAX][RC_DEPENDENCY_TOKEN_MAX],
             size_t *count, const char *token, size_t length)
{
    size_t i;

    if (!valid_token(token, length))
        return -1;
    for (i = 0; i < *count; i++) {
        if (strlen(list[i]) == length &&
            memcmp(list[i], token, length) == 0)
            return 0;
    }
    if (*count >= RC_DEPENDENCY_LIST_MAX)
        return -1;
    memcpy(list[*count], token, length);
    list[*count][length] = '\0';
    (*count)++;
    return 0;
}

static int
parse_value(const char *value, size_t length,
            char list[RC_DEPENDENCY_LIST_MAX][RC_DEPENDENCY_TOKEN_MAX],
            size_t *count)
{
    size_t offset = 0;

    while (offset < length) {
        size_t start;
        while (offset < length && isspace((unsigned char)value[offset]))
            offset++;
        if (offset >= length || value[offset] == '#')
            break;
        start = offset;
        while (offset < length && !isspace((unsigned char)value[offset]))
            offset++;
        if (append_token(list, count, value + start, offset - start) != 0)
            return -1;
    }
    return 0;
}

int
rc_dependencies_parse(const char *text, size_t length,
                      struct rc_dependency_metadata *metadata)
{
    size_t offset = 0;

    if (!text || !metadata || length > RC_DEPENDENCY_INPUT_MAX)
        return -1;
    memset(metadata, 0, sizeof(*metadata));

    while (offset < length) {
        size_t line_start = offset, line_end, p, key_start, key_length;
        char *list = NULL;
        size_t *count = NULL;

        while (offset < length && text[offset] != '\n')
            offset++;
        line_end = offset;
        if (offset < length)
            offset++;
        if (line_end > line_start && text[line_end - 1] == '\r')
            line_end--;

        p = line_start;
        while (p < line_end && (text[p] == ' ' || text[p] == '\t'))
            p++;
        if (p >= line_end || text[p] != '#')
            continue;
        p++;
        while (p < line_end && (text[p] == ' ' || text[p] == '\t'))
            p++;
        key_start = p;
        while (p < line_end &&
               (text[p] >= 'A' && text[p] <= 'Z'))
            p++;
        key_length = p - key_start;
        if (p >= line_end || text[p] != ':')
            continue;
        p++;

        if (key_length == 7 && memcmp(text + key_start, "REQUIRE", 7) == 0) {
            list = (char *)metadata->require;
            count = &metadata->require_count;
        } else if (key_length == 6 &&
                   memcmp(text + key_start, "BEFORE", 6) == 0) {
            list = (char *)metadata->before;
            count = &metadata->before_count;
        } else if (key_length == 7 &&
                   memcmp(text + key_start, "KEYWORD", 7) == 0) {
            list = (char *)metadata->keyword;
            count = &metadata->keyword_count;
        } else {
            continue;
        }

        if (parse_value(text + p, line_end - p,
                        (char (*)[RC_DEPENDENCY_TOKEN_MAX])list,
                        count) != 0) {
            memset(metadata, 0, sizeof(*metadata));
            return -1;
        }
    }
    return 0;
}

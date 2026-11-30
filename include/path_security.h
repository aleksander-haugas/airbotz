#ifndef AIRBOTZ_PATH_SECURITY_H
#define AIRBOTZ_PATH_SECURITY_H

#include <sys/types.h>

/* Open an absolute file path relative to validated, pinned parent descriptors.
 * O_NOFOLLOW is always enforced for the final component. */
int path_open_file(const char *path, int flags, mode_t mode);

/* Validate parent directories without opening the final component. */
int path_parent_is_trusted(const char *path);

#endif

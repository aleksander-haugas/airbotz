#ifndef AIRBOTZ_PATH_SECURITY_H
#define AIRBOTZ_PATH_SECURITY_H

/* Validate all parent directories of an absolute file path. */
int path_parent_is_trusted(const char *path);

#endif

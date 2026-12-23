#ifndef AIRBOTZ_RC_DEPENDENCIES_SCAN_H
#define AIRBOTZ_RC_DEPENDENCIES_SCAN_H

#include "rc_dependencies.h"

#define RC_DEPENDENCY_SERVICES_MAX 512
#define RC_DEPENDENCY_SERVICE_NAME_MAX 64

struct rc_dependency_service {
    char name[RC_DEPENDENCY_SERVICE_NAME_MAX];
    char origin[16];
    struct rc_dependency_metadata metadata;
};

/*
 * Read metadata from regular rc.d files only. Symlinks and non-regular files
 * are ignored. Directories and files are opened without following symlinks.
 * Missing optional directories are tolerated; other enumeration/read errors
 * fail the whole snapshot. Returns zero on success.
 */
int rc_dependencies_scan(const char *system_dir, const char *local_dir,
                         struct rc_dependency_service *services,
                         size_t capacity, size_t *service_count);

#endif

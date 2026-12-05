#ifndef AIRBOTZ_INTEGRITY_DB_H
#define AIRBOTZ_INTEGRITY_DB_H

#include <sys/types.h>
#include <stddef.h>
#include <stdint.h>

#define INTEGRITY_DB_PATH_SIZE 1024
#define INTEGRITY_DB_DIGEST_SIZE 32
#define INTEGRITY_DB_MAX_ENTRIES 100000U

enum integrity_object_type {
    INTEGRITY_OBJECT_REGULAR = 1,
    INTEGRITY_OBJECT_DIRECTORY = 2,
    INTEGRITY_OBJECT_SYMLINK = 3,
    INTEGRITY_OBJECT_OTHER = 4
};

/* Paths are root-relative, normalized, and never contain a leading slash. */
struct integrity_entry {
    char path[INTEGRITY_DB_PATH_SIZE];
    uint32_t type;
    uint64_t uid;
    uint64_t gid;
    uint32_t mode;
    uint64_t size;
    unsigned char sha256[INTEGRITY_DB_DIGEST_SIZE];
};

/*
 * Identifies the exact approved scan policy. policy_sha256 is computed from
 * the complete ordered candidate list, including optional roots.
 */
struct integrity_db_profile {
    uint32_t policy_version;
    uint32_t root_count;
    uint64_t generation;
    unsigned char policy_sha256[INTEGRITY_DB_DIGEST_SIZE];
};

/*
 * Store/load a versioned manifest beneath an already-open, trusted directory.
 * The directory must belong to owner and must not be group/other writable.
 * The manifest is atomically replaced, mode 0600, and never follows symlinks.
 */
int integrity_db_create_at(int dirfd, const char *name, uid_t owner,
                          const struct integrity_db_profile *profile,
                          const struct integrity_entry *entries, size_t count);
int integrity_db_write_at(int dirfd, const char *name, uid_t owner,
                          const struct integrity_db_profile *profile,
                          const struct integrity_entry *entries, size_t count);
int integrity_db_read_at(int dirfd, const char *name, uid_t owner,
                         struct integrity_db_profile *profile,
                         struct integrity_entry **entries, size_t *count);
void integrity_db_free(struct integrity_entry *entries);

#endif

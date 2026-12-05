#ifndef AIRBOTZ_INTEGRITY_SIGNATURE_H
#define AIRBOTZ_INTEGRITY_SIGNATURE_H

#include <sys/types.h>

/*
 * Verify a detached Ed25519 signature over the exact manifest bytes.
 * Manifest and signature are opened relative to a trusted state directory.
 * The public key is a PEM file at an absolute path.
 */
int integrity_signature_verify_at(int dirfd, const char *manifest_name,
    const char *signature_name, const char *public_key_path, uid_t owner);

#endif

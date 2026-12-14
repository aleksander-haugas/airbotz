#ifndef AIRBOTZ_PROVIDER_SECRETS_H
#define AIRBOTZ_PROVIDER_SECRETS_H

#define PROVIDER_SECRET_MAX 512

struct provider_secrets {
    char abuseipdb[PROVIDER_SECRET_MAX + 1];
    char spamhaus_dqs[PROVIDER_SECRET_MAX + 1];
};

/*
 * Provider credentials are stored in a separate owner-only file.
 * load: 0 loaded, 1 file absent (no credentials configured), -1 invalid/untrusted.
 * save: 0 durable replacement, -1 not replaced, -2 replaced but directory durability uncertain.
 * clear: removes the selected credential and atomically saves the remainder.
 */
int provider_secrets_load(const char *path, struct provider_secrets *secrets);
int provider_secrets_save(const char *path, const struct provider_secrets *secrets);
int provider_secrets_clear(const char *path, struct provider_secrets *secrets,
                           const char *provider);
int provider_secrets_validate_value(const char *value);

#endif

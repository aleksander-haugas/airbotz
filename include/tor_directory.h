#ifndef AIRBOTZ_TOR_DIRECTORY_H
#define AIRBOTZ_TOR_DIRECTORY_H

#include <stddef.h>

#define TOR_DIRECTORY_MAX_ADDRESSES 65536U
#define TOR_DIRECTORY_JSON_MAX_BYTES (16U * 1024U * 1024U)

struct tor_directory_address {
    char address[46];
    int is_exit;
};

/*
 * Parse an Onionoo /details document containing running relays.
 * Every accepted or_addresses and exit_addresses value is normalized to an
 * IP literal. Duplicate addresses are merged; is_exit is set if any relay
 * reports the address in exit_addresses.
 *
 * Returns 0 only for a structurally valid document with at least one relay
 * and at least one accepted public address.
 */
int tor_directory_parse(const void *json, size_t json_length,
    struct tor_directory_address *addresses, size_t address_capacity,
    size_t *address_count);

/* Returns 1 for a matching relay, 0 when absent, -1 for invalid input. */
int tor_directory_lookup(const struct tor_directory_address *addresses,
    size_t address_count, const char *address, int *is_exit);

#endif

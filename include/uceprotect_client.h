#ifndef AIRBOTZ_UCEPROTECT_CLIENT_H
#define AIRBOTZ_UCEPROTECT_CLIENT_H

enum uceprotect_level_status {
    UCEPROTECT_DNS_ERROR = -1,
    UCEPROTECT_NOT_LISTED = 0,
    UCEPROTECT_LISTED = 1
};

struct uceprotect_result {
    enum uceprotect_level_status level1;
    enum uceprotect_level_status level2;
    enum uceprotect_level_status level3;
};

/* Build the reverse-IPv4 A-query for levels 1, 2 or 3. */
int uceprotect_build_query(const char *address, unsigned int level,
    char *query, unsigned long query_size);

/* Only the observed/documented 127.0.0.2 response is accepted as listed. */
enum uceprotect_level_status uceprotect_classify_a_record(
    const char *address);
enum uceprotect_level_status uceprotect_classify_resolver_error(
    int resolver_error);

/* Queries all three levels independently; failures remain inconclusive. */
int uceprotect_check(const char *address, struct uceprotect_result *result);

#endif

#ifndef AIRBOTZ_TOR_DIRECTORY_RUNTIME_H
#define AIRBOTZ_TOR_DIRECTORY_RUNTIME_H

#include <stddef.h>

int tor_directory_runtime_init(void);
int tor_directory_runtime_start_refresh(void);
void tor_directory_runtime_shutdown(void);
int tor_directory_runtime_lookup(const char *address, int *is_exit);
size_t tor_directory_runtime_address_count(void);
const char *tor_directory_runtime_last_modified(void);

#endif

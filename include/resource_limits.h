#ifndef AIRBOTZ_RESOURCE_LIMITS_H
#define AIRBOTZ_RESOURCE_LIMITS_H

/* Apply conservative process-wide limits before daemon initialization. */
int resource_limits_apply(void);

#endif

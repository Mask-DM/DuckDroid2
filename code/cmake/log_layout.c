// SPDX-License-Identifier: GPL-2.0-only
// C headers provide the wire layout without importing target libc++ into the host.
#include <private/android_filesystem_config.h>
#include <private/android_logger.h>

_Static_assert(sizeof(((android_log_header_t*)0)->tid) == 2, "log tid width");
_Static_assert(sizeof(((android_log_header_t*)0)->id) == 1, "log id width");
_Static_assert(sizeof(((android_log_header_t*)0)->realtime.tv_sec) == 4, "log seconds width");
_Static_assert(sizeof(((android_log_header_t*)0)->realtime.tv_nsec) == 4, "log nanoseconds width");
_Static_assert(LOGGER_ENTRY_MAX_PAYLOAD <= UINT16_MAX, "SVC log payload size");

#define ABI(name, expr) const long name = (expr)
#define FIELD(name, type, field) ABI(name, __builtin_offsetof(type, field))
ABI(kHeader, sizeof(android_log_header_t));
ABI(kPayload, LOGGER_ENTRY_MAX_PAYLOAD);
ABI(kLogdUid, AID_LOGD);
FIELD(kId, android_log_header_t, id);
FIELD(kTid, android_log_header_t, tid);
FIELD(kSec, android_log_header_t, realtime.tv_sec);
FIELD(kNsec, android_log_header_t, realtime.tv_nsec);
ABI(kSecurity, LOG_ID_SECURITY);
ABI(kKernel, LOG_ID_KERNEL);
ABI(kCount, LOG_ID_MAX);
ABI(kEvents, LOG_ID_EVENTS);
ABI(kStats, LOG_ID_STATS);

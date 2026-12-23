#ifndef NEU_DISCOVERY_CHUNK_H
#define NEU_DISCOVERY_CHUNK_H

#include "discovery/session.h"

#define DISCOVERY_CHUNK_METADATA 4096
#define DISCOVERY_CHUNK_BODY (DISCOVERY_BASE64_MAX + DISCOVERY_CHUNK_METADATA)

int discovery_chunk_request(const char *body, size_t size,
                            struct discovery_progress *progress);

#endif

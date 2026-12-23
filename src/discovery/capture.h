#ifndef NEU_DISCOVERY_CAPTURE_H
#define NEU_DISCOVERY_CAPTURE_H

#include "engine.h"
#include "worker.h"
#include <signal.h>

// Borrowed only for the call. NULL is a heartbeat, never a new revision.
// Return false to retry on a later tick instead of waiting for a reader.
typedef bool (*discovery_publish_fn)(const json_t *doc);

// Zero seconds reads through EOF. A live handle must be non-blocking.
// The caller owns pc, the optional zeroed register store and the document
// returned on success or WORKER_LOSS. Previews borrow the store synchronously.
int discovery_collect(pcap_t *pc, enum discovery_output output, int seconds,
                      const volatile sig_atomic_t *stop,
                      discovery_publish_fn         publish,
                      struct register_store *store, json_t **doc);
#endif

#ifndef NEU_DISCOVERY_ENGINE_H
#define NEU_DISCOVERY_ENGINE_H

#include <jansson.h>
#include <pcap/pcap.h>
#include <stdbool.h>

enum discovery_output {
    DISCOVERY_INVENTORY,
    DISCOVERY_LOCAL_INVENTORY,
    DISCOVERY_READS
};
struct discovery_engine;
struct register_store;
struct discovery_engine *discovery_new(enum discovery_output  output,
                                       struct register_store *store);
const char *             discovery_feed(struct discovery_engine * r,
                                        const struct pcap_pkthdr *header,
                                        const uint8_t *           data);
// An owned inventory view without flushing partial frames or transactions.
json_t *discovery_snapshot(const struct discovery_engine *r);
// A new kernel loss indication invalidates continuity across the next poll.
void discovery_capture_loss(struct discovery_engine *r);
// A readable prefix can be sealed even if the capture source failed later.
// On success the caller owns *doc, which may carry partial=true.
const char *discovery_finish(struct discovery_engine *r, bool source_error,
                             json_t **doc);
void        discovery_free(struct discovery_engine *r);
#endif

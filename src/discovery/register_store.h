#ifndef NEU_DISCOVERY_REGISTER_STORE_H
#define NEU_DISCOVERY_REGISTER_STORE_H

#include "inventory.h"
#include "registers.h"

struct register_store {
    struct discovery_registers snapshot;
    uint16_t slots[4096]; // row index + 1, zero is an unused slot
    uint64_t response_id, discontinuity;
    int      archive_fd;
    bool     live;
};

// Previous bytes belong to this exact connection and read range only.
struct register_block {
    uint8_t  data[250];
    bool     valid, interrupted;
    int64_t  at, period;
    uint64_t discontinuity;
};

void register_store_observe(struct register_store *store,
                            struct register_block *block, struct peer server,
                            struct peer client, uint64_t connection,
                            const struct discovery_event *event);
#endif

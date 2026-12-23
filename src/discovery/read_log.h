#ifndef NEU_DISCOVERY_READ_LOG_H
#define NEU_DISCOVERY_READ_LOG_H
#include "inventory.h"

struct read_log {
    json_t *reads, *registers;
    size_t  points;
};

bool read_log_append(struct read_log *log, struct peer server,
                     struct peer client, const struct discovery_event *event,
                     struct discovery_counts *counts);
#endif

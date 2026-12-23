#ifndef NEU_DISCOVERY_RESULT_IO_H
#define NEU_DISCOVERY_RESULT_IO_H

#include "registers.h"
#include "worker.h"
#include <jansson.h>
#include <stdbool.h>
#include <stdint.h>

#define DISCOVERY_META_MAX 256
#define DISCOVERY_BODY_MAX (DISCOVERY_OUTPUT_MAX - DISCOVERY_META_MAX)

// Single live slot between binaries of the same build. Byte zero is written
// last. A change set is optional and never published without the full view.
enum { COMMITTED = 1, HEARTBEAT, WITH_DELTA, WITH_REGISTERS = 4 };
struct discovery_header {
    uint32_t base, delta_size;
};
struct discovery_publisher {
    json_t *                          previous;
    uint32_t                          revision;
    int                               registers_fd;
    const struct discovery_registers *registers;
};
struct discovery_update {
    bool                        heartbeat;
    uint32_t                    base;
    char *                      delta;
    struct discovery_registers *registers;
};

// The worker owns the last published document, including if a send is skipped.
bool discovery_send_snapshot(int fd, const json_t *doc,
                             struct discovery_publisher *publisher);
// NULL update selects final output after reaping the worker. Otherwise
// consume one live slot. Both strings and the register copy belong to the
// caller.
char *discovery_read_result(int fd, int registers_fd,
                            struct discovery_update *update);
#endif

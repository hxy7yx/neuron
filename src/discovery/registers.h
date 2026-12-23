#ifndef NEU_DISCOVERY_REGISTERS_H
#define NEU_DISCOVERY_REGISTERS_H

#include "worker.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Same-build IPC. No pointers, packet text or parser objects cross this
// boundary.
#define DISCOVERY_REGISTER_MAX 2000
#define DISCOVERY_REGISTER_PAGE 128
#define DISCOVERY_REGISTER_FD 3
#define DISCOVERY_PREVIEW_FD 4
#define DISCOVERY_REGISTER_ARG "--register-history"
#define DISCOVERY_SAMPLE_MAX 6000
#define DISCOVERY_ARCHIVE_ARG "--archive"
#define DISCOVERY_ARCHIVE_FD 5
#define DISCOVERY_BATCH 1000
#define DISCOVERY_MATCH_MAX 50
#define DISCOVERY_MATCH_BODY (16 * 1024)

enum discovery_register_area {
    REGISTER_NONE,
    REGISTER_COIL,
    REGISTER_DISCRETE,
    REGISTER_HOLDING,
    REGISTER_INPUT
};

static inline const char *discovery_area_name(unsigned area)
{
    static const char *const names[] = { NULL, "coil", "discrete", "holding",
                                         "input" };
    return area <= REGISTER_INPUT ? names[area] : NULL;
}

struct discovery_register {
    int64_t  first_seen, raw_at, last_change;
    uint64_t samples, steps, changes, response_id, connection;
    uint32_t device, client;
    uint16_t port, address, raw, min, max;
    uint16_t client_port, transaction, start, count, latency_ms;
    uint8_t  unit, area;
    uint16_t index;
};

enum sample_kind { SAMPLE_FIRST, SAMPLE_STEP, SAMPLE_GAP };
// Relative row indices are remapped to the sorted copy on receipt. A step
// always refers to a previous sample of this exact block and connection.
struct discovery_sample {
    int64_t  at, prior_at;
    uint64_t response_id;
    uint16_t index, raw, previous, kind;
};

struct discovery_register_header {
    uint32_t version, count, partial, row_size;
    uint64_t dropped_samples;
    uint32_t samples, sample_size;
    uint64_t evicted;
    int64_t  evicted_through;
};

struct discovery_registers {
    struct discovery_register_header header;
    struct discovery_register        rows[DISCOVERY_REGISTER_MAX];
    struct discovery_sample          history[DISCOVERY_SAMPLE_MAX];
};

_Static_assert(sizeof(struct discovery_registers) <= DISCOVERY_OUTPUT_MAX,
               "register snapshot exceeds its staging slot");

// Live and sealed data have independent bounded anonymous files.
// Live reads must finish before the inventory commit marker is released.
bool                        discovery_write_registers(int fd, bool partial,
                                                      const struct discovery_registers *source);
struct discovery_registers *discovery_read_registers(int fd);
struct discovery_registers *discovery_read_saved(int fd, size_t offset,
                                                 size_t length);
bool discovery_sample_valid(const struct discovery_sample *   s,
                            const struct discovery_registers *table);
int  discovery_chronological(const void *left, const void *right);

#endif

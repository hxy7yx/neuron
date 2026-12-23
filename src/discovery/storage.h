#ifndef NEU_DISCOVERY_STORAGE_H
#define NEU_DISCOVERY_STORAGE_H

#include "registers.h"
#include "session.h"

#define DISCOVERY_STORAGE "NEURON_DISCOVERY_STORAGE"
#define DISCOVERY_SLOTS 4
#define DISCOVERY_RETENTION_S (7 * 24 * 60 * 60)
#define DISCOVERY_SAVE_MS 30000
#ifndef DISCOVERY_ARCHIVE_PAGES
#define DISCOVERY_ARCHIVE_PAGES 2048
#endif
#define DISCOVERY_ARCHIVE_SAMPLES (DISCOVERY_ARCHIVE_PAGES * DISCOVERY_BATCH)

// Local, versioned checkpoint. No pointers, open descriptors or capture bytes
// are persisted. Variable-length sections follow in the same atomic file.
struct saved_job {
    uint32_t version, size;
    int64_t  id, revision, published_at, elapsed, saved_at, result_session;
    uint64_t pages;
    uint32_t seconds, final, chunked, reusable, total, received, processed,
        next_seq;
    uint32_t body_size, table_size;
    int64_t  cpu_us, peak_rss_kib;
    char     state[16], reason[64], filename[256], network[65], request_id[65];
    uint8_t  digest[DISCOVERY_SHA256_SIZE];
};

struct checkpoint {
    struct saved_job            meta;
    char *                      body;
    struct discovery_registers *table;
};

int  storage_open(json_int_t *latest);
bool storage_begin(int dir, json_int_t id);
bool storage_save(int dir, struct checkpoint *cp);
bool storage_load(int dir, unsigned slot, struct checkpoint *out);
void storage_discard(int dir, unsigned slot);
void checkpoint_free(struct checkpoint *cp);

struct archive_page {
    uint8_t                 digest[DISCOVERY_SHA256_SIZE];
    uint64_t                id, number;
    int64_t                 lost_through;
    struct discovery_sample samples[DISCOVERY_BATCH];
};
int  archive_create(int dir, json_int_t id);
bool archive_append(int fd, struct archive_page *page);
typedef int (*archive_visitor)(void *ctx, const struct discovery_sample *s);
int archive_visit(int dir, json_int_t id,
                  const struct discovery_registers *table,
                  archive_visitor visitor, void *ctx, uint64_t *lost,
                  int64_t *through);
#endif

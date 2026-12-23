#include "register_store.h"
#include <errno.h>
#include <poll.h>
#include <string.h>
#include <unistd.h>

_Static_assert(DISCOVERY_SAMPLE_MAX % DISCOVERY_BATCH == 0,
               "aligned history batches");

// No deletions or resizing. At most half of the hash table is occupied.
static struct discovery_register *find(struct register_store *store,
                                       struct peer server, uint8_t unit,
                                       uint8_t area, uint16_t address)
{
    struct discovery_registers *table = &store->snapshot;
    uint32_t key = server.ip ^ ((uint32_t) server.port << 16) ^
        ((uint32_t) unit << 8) ^ area;
    key      = (key ^ (key >> 16)) * 0x9e3779b1u + address;
    size_t n = sizeof(store->slots) / sizeof(store->slots[0]);
    key *= 0x85ebca6bu;
    size_t slot = (key ^ (key >> 16)) % n;
    while (store->slots[slot]) {
        struct discovery_register *row = table->rows + store->slots[slot] - 1;
        if (row->device == server.ip && row->port == server.port &&
            row->unit == unit && row->area == area && row->address == address)
            return row;
        slot = (slot + 1) % n;
    }
    if (table->header.count == DISCOVERY_REGISTER_MAX) {
        table->header.dropped_samples++;
        return NULL;
    }
    struct discovery_register *row = &table->rows[table->header.count++];
    store->slots[slot]             = table->header.count;
    row->device                    = server.ip;
    row->port                      = server.port;
    row->unit                      = unit;
    row->area                      = area;
    row->address                   = address;
    return row;
}

// Never stall a live capture. A file import can wait briefly for its local
// reader. After a partial page the sender stops, and the reader discards the
// incomplete tail. Neither path retries indefinitely on a full disk.
static bool send_page(int fd, const void *data, size_t size, bool live)
{
    const uint8_t *p = data;
    while (size) {
        ssize_t n = write(fd, p, size);
        if (n > 0) {
            p += n;
            size -= n;
        } else if (n < 0 && errno == EAGAIN && !live) {
            struct pollfd writer = { .fd = fd, .events = POLLOUT };
            if (poll(&writer, 1, 200) <= 0 || !(writer.revents & POLLOUT))
                return false;
        } else
            return false;
    }
    return true;
}

// Keep the last observations in decode order. On publication the receiving
// side sorts by observation time and response ID, including late arrivals.
static void remember(struct register_store *    store,
                     struct discovery_register *row, int64_t at,
                     uint64_t response_id, uint16_t raw, enum sample_kind kind,
                     int64_t prior_at, uint16_t previous)
{
    struct discovery_registers *      table  = &store->snapshot;
    struct discovery_register_header *header = &table->header;
    struct discovery_sample *         item;
    if (header->samples < DISCOVERY_SAMPLE_MAX)
        item = &table->history[header->samples++];
    else {
        item = &table->history[header->evicted % DISCOVERY_SAMPLE_MAX];
        // Send the oldest contiguous page before overwriting its first row.
        // Only the evicted prefix belongs to the archive at each revision.
        // Stop on the first missed page so later samples cannot fill a hole.
        if (store->archive_fd > 0 && header->evicted % DISCOVERY_BATCH == 0) {
            size_t bytes = DISCOVERY_BATCH * sizeof(*item);
            if (!send_page(store->archive_fd, item, bytes, store->live))
                store->archive_fd = -1;
        }
        ++header->evicted;
        if (item->at > header->evicted_through)
            header->evicted_through = item->at;
    }
    *item = (struct discovery_sample) { .at          = at,
                                        .response_id = response_id,
                                        .index       = row - table->rows,
                                        .raw         = raw,
                                        .kind        = kind,
                                        .prior_at    = prior_at,
                                        .previous    = previous };
}

void register_store_observe(struct register_store *store,
                            struct register_block *block, struct peer server,
                            struct peer client, uint64_t connection,
                            const struct discovery_event *e)
{
    if (!store || !e->register_area)
        return;
    if (e->exception) {
        if (block)
            block->interrupted = true;
        return;
    }
    bool bits = e->register_area <= REGISTER_DISCRETE;
    if (!discovery_area_name(e->register_area) || !e->count ||
        e->count > (bits ? 2000u : 125u) || e->start > 65536u - e->count ||
        e->encoding != (bits ? DATA_BITS_LSB : DATA_WORDS_BE) || !e->data ||
        e->size != (bits ? (e->count + 7) / 8 : e->count * 2) ||
        e->transaction > UINT16_MAX || e->request_at < 0 ||
        e->response_at < e->request_at ||
        e->response_at - e->request_at > UINT16_MAX) {
        store->snapshot.header.dropped_samples += e->count;
        if (block)
            block->interrupted = true;
        return;
    }
    ++store->response_id;
    bool    previous = block && block->valid;
    int64_t interval = previous ? e->response_at - block->at : 0;
    // A zero interval is valid (two responses in the same millisecond).
    bool step = previous && interval >= 0 && !block->interrupted &&
        block->discontinuity == store->discontinuity &&
        (!block->period || block->period > INT64_MAX / 3 ||
         interval <= 3 * block->period);
    for (uint32_t i = 0; i < e->count; ++i) {
        struct discovery_register *row =
            find(store, server, e->unit, e->register_area, e->start + i);
        if (!row)
            continue;
        uint16_t raw    = discovery_value_at(e->data, bits, i);
        uint16_t prior  = step ? discovery_value_at(block->data, bits, i) : 0;
        bool     linked = previous && interval >= 0;
        remember(store, row, e->response_at, store->response_id, raw,
                 step ? SAMPLE_STEP : linked ? SAMPLE_GAP : SAMPLE_FIRST,
                 linked ? block->at : 0, prior);
        if (!row->samples || e->response_at < row->first_seen)
            row->first_seen = e->response_at;
        if (!row->samples || raw < row->min)
            row->min = raw;
        if (!row->samples || raw > row->max)
            row->max = raw;
        ++row->samples;
        if (step) {
            ++row->steps;
            if (raw != prior) {
                ++row->changes;
                if (row->last_change < e->response_at)
                    row->last_change = e->response_at;
            }
        }
        // Older captures contribute evidence, but cannot roll a value back.
        // At equal timestamps the later decoded response wins.
        if (e->response_at < row->raw_at)
            continue;
        row->raw         = raw;
        row->raw_at      = e->response_at;
        row->response_id = store->response_id;
        row->connection  = connection;
        row->client      = client.ip;
        row->client_port = client.port;
        row->transaction = e->transaction;
        row->start       = e->start;
        row->count       = e->count;
        row->latency_ms  = e->response_at - e->request_at;
    }
    if (block && interval >= 0) {
        if (!step || interval)
            block->period = step ? interval : 0;
        block->at            = e->response_at;
        block->discontinuity = store->discontinuity;
        block->valid         = true;
        block->interrupted   = false;
        memcpy(block->data, e->data, e->size);
    }
}

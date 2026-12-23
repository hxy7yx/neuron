#include "registers.h"
#include <stdlib.h>
#include <unistd.h>

enum { REGISTER_VERSION = 2 };

static int compare(const void *left, const void *right)
{
    const struct discovery_register *a = left, *b = right;
    if (a->device != b->device)
        return a->device < b->device ? -1 : 1;
    if (a->port != b->port)
        return (int) a->port - b->port;
    if (a->unit != b->unit)
        return (int) a->unit - b->unit;
    if (a->area != b->area)
        return (int) a->area - b->area;
    return (int) a->address - b->address;
}

int discovery_chronological(const void *left, const void *right)
{
    const struct discovery_sample *a = left, *b = right;
    if (a->at != b->at)
        return a->at < b->at ? -1 : 1;
    if (a->response_id != b->response_id)
        return a->response_id < b->response_id ? -1 : 1;
    return (int) a->index - b->index;
}

bool discovery_write_registers(int fd, bool partial,
                               const struct discovery_registers *source)
{
    if (!source || source->header.count > DISCOVERY_REGISTER_MAX ||
        source->header.samples > DISCOVERY_SAMPLE_MAX)
        return false;
    struct discovery_register_header header = source->header;
    header.version                          = REGISTER_VERSION;
    header.partial                          = partial || header.dropped_samples;
    header.row_size                         = sizeof(source->rows[0]);
    size_t bytes                            = header.count * header.row_size;
    header.sample_size                      = sizeof(source->history[0]);
    size_t samples = header.samples * header.sample_size;
    return pwrite(fd, source->rows, bytes, sizeof(header)) == (ssize_t) bytes &&
        pwrite(fd, source->history, samples, sizeof(header) + bytes) ==
        (ssize_t) samples &&
        pwrite(fd, &header, sizeof(header), 0) == sizeof(header);
}

static bool valid(const struct discovery_register *row)
{
    bool bits = row->area <= REGISTER_DISCRETE;
    return discovery_area_name(row->area) && row->count &&
        row->count <= (bits ? 2000 : 125) && row->start + row->count <= 65536 &&
        row->address >= row->start && row->address < row->start + row->count &&
        row->min <= row->raw && row->raw <= row->max &&
        (!bits || row->max <= 1) && row->samples && row->samples <= INT64_MAX &&
        row->steps < row->samples && row->changes <= row->steps &&
        row->first_seen >= 0 && row->first_seen <= row->raw_at &&
        row->latency_ms <= row->raw_at &&
        (!row->changes ||
         (row->last_change >= row->first_seen &&
          row->last_change <= row->raw_at)) &&
        row->response_id && row->response_id <= INT64_MAX && row->connection &&
        row->connection <= INT64_MAX;
}

bool discovery_sample_valid(const struct discovery_sample *   s,
                            const struct discovery_registers *table)
{
    if (s->index >= table->header.count || !s->response_id ||
        s->response_id > INT64_MAX || s->kind > SAMPLE_GAP || s->prior_at < 0 ||
        s->prior_at > s->at || (s->kind == SAMPLE_FIRST && s->prior_at) ||
        (s->kind != SAMPLE_STEP && s->previous))
        return false;
    const struct discovery_register *r = &table->rows[s->index];
    return s->at >= r->first_seen && s->at <= r->raw_at &&
        (s->kind == SAMPLE_FIRST || s->prior_at >= r->first_seen) &&
        s->raw >= r->min && s->raw <= r->max &&
        (s->kind != SAMPLE_STEP ||
         (s->previous >= r->min && s->previous <= r->max));
}

static struct discovery_registers *read_table(int fd, size_t offset,
                                              size_t length, bool saved)
{
    struct discovery_register_header header;
    if (fd < 0 ||
        pread(fd, &header, sizeof(header), offset) != sizeof(header) ||
        header.version != REGISTER_VERSION || header.partial > 1 ||
        header.row_size != sizeof(struct discovery_register) ||
        header.count > DISCOVERY_REGISTER_MAX ||
        header.sample_size != sizeof(struct discovery_sample) ||
        header.samples > DISCOVERY_SAMPLE_MAX || header.evicted > INT64_MAX ||
        header.evicted_through < 0 ||
        (!header.evicted && header.evicted_through) ||
        (header.evicted && header.samples != DISCOVERY_SAMPLE_MAX) ||
        header.dropped_samples > INT64_MAX ||
        (header.dropped_samples && !header.partial))
        return NULL;
    struct discovery_registers *copy = malloc(sizeof(*copy));
    if (!copy)
        return NULL;
    copy->header   = header;
    size_t bytes   = header.count * sizeof(copy->rows[0]);
    size_t samples = header.samples * sizeof(copy->history[0]);
    if ((saved && length != sizeof(header) + bytes + samples) ||
        pread(fd, copy->rows, bytes, offset + sizeof(header)) !=
            (ssize_t) bytes ||
        pread(fd, copy->history, samples, offset + sizeof(header) + bytes) !=
            (ssize_t) samples)
        goto fail;
    // Sort once per publication, outside the session lock. REST uses this
    // order for paging, as-of queries and same-response word pairs.
    uint16_t order[DISCOVERY_REGISTER_MAX] = { 0 };
    if (!saved) {
        for (size_t i = 0; i < header.count; ++i)
            copy->rows[i].index = i;
        qsort(copy->rows, header.count, sizeof(copy->rows[0]), compare);
    }
    for (size_t i = 0; i < header.count; ++i) {
        unsigned orig = copy->rows[i].index;
        if (orig >= header.count || order[orig] || !valid(&copy->rows[i]) ||
            (i && compare(&copy->rows[i - 1], &copy->rows[i]) >= 0))
            goto fail;
        order[orig] = i + 1;
    }
    for (size_t i = 0; i < header.samples; ++i) {
        struct discovery_sample *s = &copy->history[i];
        if (s->index >= header.count)
            goto fail;
        if (!saved)
            s->index = order[s->index] - 1;
        if (!discovery_sample_valid(s, copy))
            goto fail;
    }
    qsort(copy->history, header.samples, sizeof(copy->history[0]),
          discovery_chronological);
    for (size_t i = 1; i < header.samples; ++i) {
        if (!discovery_chronological(&copy->history[i - 1], &copy->history[i]))
            goto fail;
    }
    return copy;
fail:
    free(copy);
    return NULL;
}

struct discovery_registers *discovery_read_registers(int fd)
{
    return read_table(fd, 0, 0, false);
}

struct discovery_registers *discovery_read_saved(int fd, size_t offset,
                                                 size_t length)
{
    return read_table(fd, offset, length, true);
}

#include "protocol.h"

enum { MAX_PENDING = 16, REQUEST_TIMEOUT_MS = 10000 };
struct request {
    bool     pending, supported_read;
    uint16_t tid, start, count;
    uint8_t  unit, function;
    int64_t  at;
};

struct modbus_state {
    struct request requests[MAX_PENDING];
};

static uint16_t u16(const uint8_t *p)
{
    return (uint16_t) p[0] << 8 | p[1];
}

static size_t frame_size(const uint8_t *p, size_t n, bool response)
{
    (void) response;
    if (n < 6)
        return 6;
    size_t len = u16(p + 4);
    return u16(p + 2) == 0 && len >= 2 && len <= 254 ? 6 + len : 0;
}

static enum discovery_probe probe(const uint8_t *p, size_t n, bool midstream)
{
    if (n < 6)
        return PROBE_MORE;
    size_t size = frame_size(p, n, false);
    if (!size)
        return PROBE_REJECT;
    if (!midstream)
        return PROBE_MATCH;
    if (size != 12)
        return PROBE_REJECT;
    if (n < 8)
        return PROBE_MORE;
    return p[7] >= 1 && p[7] <= 4 ? PROBE_MATCH : PROBE_REJECT;
}

static enum discovery_message decode(void *state, bool response,
                                     const uint8_t *p, size_t n, int64_t at,
                                     struct discovery_counts *counts,
                                     struct discovery_event * event)
{
    struct modbus_state *modbus = state;
    uint16_t             tid    = u16(p);
    struct request *     match = NULL, *available = NULL;
    for (size_t i = 0; i < MAX_PENDING; i++) {
        struct request *q = &modbus->requests[i];
        // Expire by capture time before checking TID reuse, even in replay.
        if (q->pending && at - q->at > REQUEST_TIMEOUT_MS) {
            if (q->supported_read) {
                counts->unanswered++;
                if (response && q->tid == tid)
                    counts->invalid++;
            }
            counts->expired++;
            q->pending = false;
        }
        if (q->pending && q->tid == tid)
            match = q;
        if (!q->pending)
            available = q;
    }
    if (!response) {
        if (match) {
            counts->ambiguous++;
            return MESSAGE_STOP;
        }
        if (!available) {
            counts->limited++;
            return MESSAGE_STOP;
        }
        *available = (struct request) { .pending  = true,
                                        .tid      = tid,
                                        .unit     = p[6],
                                        .function = p[7],
                                        .at       = at };
        if (n == 12 && p[7] >= 1 && p[7] <= 4) {
            available->start          = u16(p + 8);
            available->count          = u16(p + 10);
            available->supported_read = available->count &&
                available->count <= (p[7] <= 2 ? 2000 : 125) &&
                (unsigned) available->start + available->count <= 65536;
        }
        return available->supported_read ? MESSAGE_REQUEST : MESSAGE_IGNORE;
    }
    if (!match)
        return MESSAGE_IGNORE;
    // A complete response consumes its slot even if validation fails.
    match->pending = false;
    if (!match->supported_read)
        return MESSAGE_IGNORE;
    bool exception = p[7] == (match->function | 0x80) && n == 9 &&
        ((p[8] >= 1 && p[8] <= 6) || p[8] == 8 || p[8] == 10 || p[8] == 11);
    bool   bits  = match->function <= 2;
    size_t bytes = bits ? (match->count + 7u) / 8u : 2u * match->count;
    if (match->unit != p[6] || at < match->at ||
        (!exception &&
         (p[7] != match->function || n != 9 + bytes || p[8] != bytes))) {
        counts->invalid++;
        return MESSAGE_IGNORE;
    }
    *event = (struct discovery_event) {
        .transaction   = tid,
        .unit          = match->unit,
        .function      = match->function,
        .area          = discovery_area_name(match->function),
        .register_area = (enum discovery_register_area) match->function,
        .start         = match->start,
        .count         = match->count,
        .request_at    = match->at,
        .response_at   = at,
        .exception     = exception ? p[8] : 0,
        .encoding =
            exception ? DATA_NONE : bits ? DATA_BITS_LSB : DATA_WORDS_BE,
        .data = exception ? NULL : p + 9,
        .size = exception ? 0 : bytes
    };
    return MESSAGE_REPLY;
}

static void finish(void *state, struct discovery_counts *counts)
{
    struct modbus_state *modbus = state;
    for (size_t i = 0; i < MAX_PENDING; ++i) {
        struct request *q = &modbus->requests[i];
        if (q->pending && q->supported_read)
            counts->unanswered++;
    }
}

const struct discovery_adapter discovery_modbus_tcp = {
    .state_size = sizeof(struct modbus_state),
    .probe      = probe,
    .frame_size = frame_size,
    .decode     = decode,
    .finish     = finish
};

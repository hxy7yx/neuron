#ifndef NEU_DISCOVERY_PROTOCOL_H
#define NEU_DISCOVERY_PROTOCOL_H

#include "protocol/catalog.h"
#include "registers.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Passive TCP adapter contract. The engine owns both byte streams and a
// zero-initialized state object per connection. Adapters never open sockets.
struct discovery_counts {
    uint64_t unanswered, ambiguous, invalid, exceptions, expired, limited;
};

enum discovery_probe { PROBE_MORE, PROBE_REJECT, PROBE_MATCH };
enum discovery_message {
    MESSAGE_IGNORE,
    MESSAGE_REQUEST,
    MESSAGE_REPLY,
    MESSAGE_STOP
};
enum discovery_encoding { DATA_NONE, DATA_WORDS_BE, DATA_BITS_LSB };

// The caller checks the payload length and excludes padding bits.
static inline uint16_t discovery_value_at(const uint8_t *p, bool bits, size_t i)
{
    return bits ? (p[i / 8] >> (i % 8)) & 1
                : ((uint16_t) p[2 * i] << 8) | p[2 * i + 1];
}

// One matched transaction. Strings are static, data is borrowed only during
// dispatch. Never pass the wire buffer or adapter state to another thread.
struct discovery_event {
    uint32_t                transaction, start, count;
    uint8_t                 unit, function, exception;
    const char *            area;
    int64_t                 request_at, response_at;
    enum discovery_encoding encoding;
    // Only adapters implementing the numeric register model opt in.
    enum discovery_register_area register_area;
    const uint8_t *              data;
    size_t                       size;
};

struct discovery_adapter {
    size_t state_size;
    // Inspect only the first client prefix. No port-based classification.
    enum discovery_probe (*probe)(const uint8_t *p, size_t n, bool midstream);
    // Return the next required buffer size, n for a complete frame, or 0
    // for invalid framing. The engine checks the bound before copying.
    size_t (*frame_size)(const uint8_t *p, size_t n, bool response);
    enum discovery_message (*decode)(void *state, bool response,
                                     const uint8_t *p, size_t n, int64_t at,
                                     struct discovery_counts *counts,
                                     struct discovery_event * event);
    void (*finish)(void *state, struct discovery_counts *counts);
};

struct discovery_protocol {
    const char *                    name;
    const struct discovery_adapter *adapter;
};

#define DECLARE(symbol, label) extern const struct discovery_adapter symbol;
DISCOVERY_PROTOCOLS(DECLARE)
#undef DECLARE
extern const struct discovery_protocol discovery_protocols[];
extern const size_t                    discovery_protocol_count;

#endif

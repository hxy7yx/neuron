#include "engine.h"
#include "inventory.h"
#include "read_log.h"
#include "register_store.h"
#include <stdlib.h>
#include <string.h>

enum {
    MAX_FLOWS    = 128,
    MAX_FRAME    = 1024,
    MAX_STATE    = 16384,
    IDLE_FLOW_MS = 120000,
    FIN          = 1,
    SYN          = 2,
    RST          = 4,
    ACK          = 16
};

struct stream {
    uint32_t next;
    size_t   used;
    uint8_t  data[MAX_FRAME];
    bool     fin;
};

struct flow {
    enum { FREE, SYN_SEEN, SYN_ACK_SEEN, OPEN, STOPPED } state;
    struct peer                      client, server;
    uint32_t                         client_isn, server_isn;
    struct stream                    side[2];
    struct service *                 service;
    bool                             read_seen, midstream;
    uint64_t                         connection, discontinuity;
    int64_t                          last_seen;
    const struct discovery_protocol *protocol;
    void *                           protocol_state;
};

struct discovery_engine {
    struct flow             flows[MAX_FLOWS];
    struct inventory *      inv;
    struct register_store * store;
    struct read_log         log;
    struct discovery_counts counts;
    uint64_t                connections;
    uint64_t incomplete, untracked, frames, malformed, skipped_vlan, gaps,
        evicted, loss_intervals;
    bool                  network_seen, stream_loss;
    enum discovery_output output;
    uint32_t              vlan[2];
    const char *          error;
};

static uint16_t u16(const uint8_t *p)
{
    return ((uint16_t) p[0] << 8) | p[1];
}

static uint32_t u32(const uint8_t *p)
{
    return ((uint32_t) u16(p) << 16) | u16(p + 2);
}

static bool same(struct peer a, struct peer b)
{
    return a.ip == b.ip && a.port == b.port;
}

static void finish_flow(struct discovery_engine *r, struct flow *f)
{
    if (f->side[0].used || f->side[1].used) {
        r->incomplete++;
        if (f->read_seen)
            r->stream_loss = true;
    }
    if (f->protocol && f->protocol->adapter->finish)
        f->protocol->adapter->finish(f->protocol_state, &r->counts);
    if (f->read_seen)
        inventory_close_connection(r->inv, f->connection);
    free(f->protocol_state);
    memset(f, 0, sizeof(*f));
}

static void stop_stream(struct discovery_engine *r, struct flow *f)
{
    if (f->read_seen)
        r->stream_loss = true;
    f->state        = STOPPED;
    f->side[0].used = f->side[1].used = 0;
    r->incomplete++;
}

// Identification is per connection. An inconclusive signature never confirms
// a service, and an overlap between signatures is not resolved by port order.
static enum discovery_probe
select_adapter(const uint8_t *data, size_t n, bool midstream,
               const struct discovery_protocol **chosen)
{
    bool more = false;
    *chosen   = NULL;
    for (size_t i = 0; i < discovery_protocol_count; ++i) {
        const struct discovery_protocol *protocol = &discovery_protocols[i];
        switch (protocol->adapter->probe(data, n, midstream)) {
        case PROBE_REJECT:
            break;
        case PROBE_MORE:
            more = true;
            break;
        case PROBE_MATCH:
            if (*chosen)
                return PROBE_REJECT;
            *chosen = protocol;
            break;
        }
    }
    if (more)
        return PROBE_MORE;
    return *chosen ? PROBE_MATCH : PROBE_REJECT;
}

void discovery_capture_loss(struct discovery_engine *r)
{
    ++r->loss_intervals;
}

static void dispatch(struct discovery_engine *r, struct flow *f, bool response,
                     const struct stream *s, int64_t at)
{
    struct discovery_event e       = { 0 };
    uint64_t               before  = r->counts.invalid + r->counts.expired;
    enum discovery_message message = f->protocol->adapter->decode(
        f->protocol_state, response, s->data, s->used, at, &r->counts, &e);
    if (r->counts.invalid + r->counts.expired != before)
        ++f->discontinuity;
    switch (message) {
    case MESSAGE_IGNORE:
        return;
    case MESSAGE_STOP:
        stop_stream(r, f);
        return;
    case MESSAGE_REQUEST:
        f->read_seen = true;
        return;
    case MESSAGE_REPLY:
        break;
    }
    if (!e.area || !e.count || e.request_at < 0 ||
        e.request_at > e.response_at || e.response_at > at) {
        r->counts.invalid++;
        ++f->discontinuity;
        return;
    }
    if (!f->service)
        f->service = inventory_service(r->inv, f->server, e.request_at);
    if (!f->service) {
        r->counts.limited++;
        stop_stream(r, f);
        return;
    }
    if (r->store)
        r->store->discontinuity =
            r->malformed + r->loss_intervals + f->discontinuity;
    if (!inventory_observe(r->inv, r->store, f->service, f->client,
                           f->connection, f->protocol->name, &e))
        r->counts.limited++;
    if (e.exception)
        r->counts.exceptions++;
    else if (r->output == DISCOVERY_READS &&
             !read_log_append(&r->log, f->server, f->client, &e, &r->counts))
        r->error = "cannot record read";
}

static void payload(struct discovery_engine *r, struct flow *f, bool response,
                    uint32_t seq, const uint8_t *p, size_t n, int64_t at)
{
    struct stream *s = &f->side[response];
    if (seq != s->next) {
        uint32_t overlap = s->next - seq;
        if (overlap >= 0x80000000u) {
            r->gaps++;
            stop_stream(r, f);
            return;
        }
        if (overlap >= n)
            return;
        p += overlap;
        n -= overlap;
    }
    s->next += (uint32_t) n;
    if (!f->protocol && response) {
        r->untracked++;
        return;
    }
    while (f->state == OPEN && !r->error) {
        if (!f->protocol) {
            if (!n)
                return;
            if (s->used == sizeof(s->data)) {
                stop_stream(r, f);
                return;
            }
            s->data[s->used++] = *p++;
            n--;
            const struct discovery_protocol *protocol;
            enum discovery_probe             probe =
                select_adapter(s->data, s->used, f->midstream, &protocol);
            if (probe == PROBE_MORE)
                continue;
            if (probe == PROBE_REJECT ||
                protocol->adapter->state_size > MAX_STATE) {
                stop_stream(r, f);
                return;
            }
            if (protocol->adapter->state_size) {
                f->protocol_state = calloc(1, protocol->adapter->state_size);
                if (!f->protocol_state) {
                    r->counts.limited++;
                    stop_stream(r, f);
                    return;
                }
            }
            f->protocol = protocol;
        }
        size_t goal =
            f->protocol->adapter->frame_size(s->data, s->used, response);
        if (!goal || goal < s->used || goal > sizeof(s->data)) {
            stop_stream(r, f);
            return;
        }
        if (goal == s->used) {
            dispatch(r, f, response, s, at);
            s->used = 0;
            if (!n)
                return;
            continue;
        }
        if (!n)
            return;
        size_t take = goal - s->used;
        if (take > n)
            take = n;
        memcpy(s->data + s->used, p, take);
        s->used += take;
        p += take;
        n -= take;
    }
}

// Only reclaim when admitting a new connection under pressure. Capture
// timestamps make this deterministic for both replay and live observation.
static struct flow *reclaim(struct discovery_engine *r, int64_t at)
{
    struct flow *old = NULL;
    for (size_t i = 0; i < MAX_FLOWS; ++i) {
        struct flow *item = &r->flows[i];
        if (at - item->last_seen >= IDLE_FLOW_MS &&
            (!old || item->last_seen < old->last_seen))
            old = item;
    }
    if (old) {
        finish_flow(r, old);
        r->evicted++;
    }
    return old;
}

static void segment(struct discovery_engine *r, struct peer src,
                    struct peer dst, const uint8_t *tcp, size_t n, size_t hdr,
                    json_int_t at)
{
    struct flow *f = NULL, *available = NULL;
    bool         response = false;
    for (size_t i = 0; i < MAX_FLOWS; i++) {
        struct flow *item = &r->flows[i];
        if (item->state == FREE) {
            available = item;
            continue;
        }
        if (same(item->client, src) && same(item->server, dst)) {
            f = item;
            break;
        }
        if (same(item->client, dst) && same(item->server, src)) {
            response = true;
            f        = item;
            break;
        }
    }
    uint8_t  flags = tcp[13];
    uint32_t seq = u32(tcp + 4), ack = u32(tcp + 8);
    if ((flags & (SYN | ACK | RST | FIN)) == SYN) {
        if (f && !f->midstream && !response && f->client_isn == seq)
            return;
        if (f)
            finish_flow(r, f);
        else
            f = available ? available : reclaim(r, at);
        if (!f) {
            r->counts.limited++;
            return;
        }
        f->connection   = ++r->connections;
        f->last_seen    = at;
        f->client       = src;
        f->server       = dst;
        f->client_isn   = seq;
        f->side[0].next = seq + 1;
        f->state        = n == hdr ? SYN_SEEN : STOPPED;
        return;
    }
    // At a late join the first bytes may be the tail of an earlier
    // response. An unresolved prefix is not proof of direction.
    if (f && f->midstream && !f->protocol && response && n > hdr &&
        (flags & (SYN | ACK | RST | FIN)) == ACK) {
        finish_flow(r, f);
        available = f;
        f         = NULL;
        response  = false;
    }
    // A capture can start long after the TCP handshake. Only admit a
    // plausible read at a segment boundary. Never publish this provisional
    // endpoint until a matching response arrives in the opposite stream.
    const struct discovery_protocol *candidate;
    if (!f && (flags & (SYN | ACK | RST | FIN)) == ACK && n > hdr &&
        select_adapter(tcp + hdr, n - hdr, true, &candidate) != PROBE_REJECT) {
        if (!available)
            available = reclaim(r, at);
        if (!available) {
            r->counts.limited++;
            return;
        }
        f               = available;
        f->connection   = ++r->connections;
        f->client       = src;
        f->server       = dst;
        f->midstream    = true;
        f->side[0].next = seq;
        f->side[1].next = ack;
        f->state        = OPEN;
    }
    if (!f) {
        if (n > hdr)
            r->untracked++;
        return;
    }
    if (flags & RST) {
        finish_flow(r, f);
        return;
    }
    if (at > f->last_seen)
        f->last_seen = at;
    if ((flags & (SYN | ACK)) == (SYN | ACK)) {
        if (f->state == SYN_SEEN && response && ack == f->side[0].next &&
            n == hdr) {
            f->server_isn   = seq;
            f->side[1].next = seq + 1;
            f->state        = SYN_ACK_SEEN;
        }
        return;
    }
    if (f->state == SYN_ACK_SEEN && !response && (flags & ACK) &&
        seq == f->side[0].next && ack == f->server_isn + 1) {
        // On loopback the gateway's own management traffic is also visible.
        // Publish a local service only after a validated protocol exchange.
        if (r->output != DISCOVERY_LOCAL_INVENTORY) {
            f->service = inventory_service(r->inv, f->server, at);
            if (!f->service) {
                r->counts.limited++;
                stop_stream(r, f);
                return;
            }
        }
        f->state = OPEN;
    }
    if (f->service && n > hdr)
        service_seen(f->service, at);
    if (f->state == OPEN && n > hdr)
        payload(r, f, response, seq, tcp + hdr, n - hdr, at);
    if (f->midstream && !f->protocol && f->state == STOPPED) {
        finish_flow(r, f);
        return;
    }
    if (flags & FIN)
        f->side[response].fin = true;
    if (f->side[0].fin && f->side[1].fin)
        finish_flow(r, f);
}

static void frame(struct discovery_engine *r, const uint8_t *p, size_t n,
                  json_int_t at)
{
    if (n < 14) {
        r->malformed++;
        return;
    }
    uint16_t type = u16(p + 12);
    p += 14;
    n -= 14;
    uint32_t tags[2] = { 0 };
    size_t   depth   = 0;
    while (type == 0x8100 || type == 0x88a8) {
        if (n < 4) {
            r->malformed++;
            return;
        }
        if (depth == 2) {
            r->skipped_vlan++;
            return;
        }
        tags[depth++] = ((uint32_t) type << 16) | (u16(p) & 0x0fff);
        type          = u16(p + 2);
        p += 4;
        n -= 4;
    }
    if (type != 0x0800)
        return;
    if (n < 20 || (p[0] >> 4) != 4) {
        r->malformed++;
        return;
    }
    if (p[9] != 6)
        return;
    size_t ihl = (p[0] & 15u) * 4, total = u16(p + 2);
    if (ihl < 20 || total < ihl || total > n || (u16(p + 6) & 0x3fff)) {
        r->malformed++;
        return;
    }
    const uint8_t *tcp      = p + ihl;
    size_t         tcp_size = total - ihl;
    if (tcp_size < 20) {
        r->malformed++;
        return;
    }
    size_t hdr = (tcp[12] >> 4) * 4;
    if (hdr < 20 || hdr > tcp_size) {
        r->malformed++;
        return;
    }
    // Only a fully validated TCP frame can establish the capture domain.
    // Never associate transactions across VLANs with overlapping addresses.
    if (r->network_seen && memcmp(tags, r->vlan, sizeof(tags)) != 0) {
        r->skipped_vlan++;
        return;
    }
    memcpy(r->vlan, tags, sizeof(tags));
    r->network_seen = true;
    struct peer src = { u32(p + 12), u16(tcp) },
                dst = { u32(p + 16), u16(tcp + 2) };
    segment(r, src, dst, tcp, tcp_size, hdr, at);
}

// Omit new zero counters to preserve the CLI v1 schema for undamaged captures.
static int diagnostic(json_t *diag, const char *name, uint64_t count)
{
    return count ? json_object_set_new(diag, name, json_integer(count)) : 0;
}

static json_t *result(const struct discovery_engine *r, bool source_error)
{
    json_t *doc = json_pack(
        "{s:i,s:[],s:{s:I,s:I,s:I,s:I,s:I,s:I}}", "version", 1, "devices",
        "diagnostics", "unanswered_reads", (json_int_t) r->counts.unanswered,
        "ambiguous_transactions", (json_int_t) r->counts.ambiguous,
        "invalid_responses", (json_int_t) r->counts.invalid,
        "exception_responses", (json_int_t) r->counts.exceptions,
        "untracked_payload_segments", (json_int_t) r->untracked,
        "incomplete_streams", (json_int_t) r->incomplete);
    if (!doc)
        return NULL;
    json_t *diag    = json_object_get(doc, "diagnostics");
    bool    partial = source_error || r->stream_loss || r->malformed ||
        r->skipped_vlan || r->counts.limited || r->gaps || r->evicted;
    if (diagnostic(diag, "expired_requests", r->counts.expired) ||
        diagnostic(diag, "malformed_frames", r->malformed) ||
        diagnostic(diag, "skipped_vlan_frames", r->skipped_vlan) ||
        diagnostic(diag, "tcp_gaps", r->gaps) ||
        diagnostic(diag, "limit_drops", r->counts.limited) ||
        diagnostic(diag, "evicted_flows", r->evicted) ||
        diagnostic(diag, "source_errors", source_error) ||
        (partial && json_object_set_new(doc, "partial", json_true()))) {
        json_decref(doc);
        return NULL;
    }
    if (r->output != DISCOVERY_READS) {
        if (json_object_set_new(diag, "frames", json_integer(r->frames)) ||
            json_object_set_new(doc, "vlan_ids", json_array()))
            goto fail;
        for (size_t i = 0; i < 2 && r->vlan[i]; ++i) {
            if (json_array_append_new(json_object_get(doc, "vlan_ids"),
                                      json_integer(r->vlan[i] & 0xfff)))
                goto fail;
        }
    } else {
        if (json_object_set(doc, "reads", r->log.reads) ||
            json_object_set_new(doc, "registers", json_array()))
            goto fail;
        const char *key;
        json_t *    reg;
        json_object_foreach(r->log.registers, key, reg)
        {
            if (json_array_append(json_object_get(doc, "registers"), reg))
                goto fail;
        }
    }
    if (inventory_render(r->inv, doc))
        goto fail;
    return doc;
fail:
    json_decref(doc);
    return NULL;
}

struct discovery_engine *discovery_new(enum discovery_output  output,
                                       struct register_store *store)
{
    struct discovery_engine *r = calloc(1, sizeof(*r));
    if (r) {
        r->output = output;
        r->store  = store;
        r->inv    = inventory_new(output != DISCOVERY_READS);
        if (output == DISCOVERY_READS) {
            r->log.reads     = json_array();
            r->log.registers = json_object();
        }
        if (!r->inv ||
            (output == DISCOVERY_READS &&
             (!r->log.reads || !r->log.registers))) {
            discovery_free(r);
            return NULL;
        }
    }
    return r;
}

const char *discovery_feed(struct discovery_engine * r,
                           const struct pcap_pkthdr *header,
                           const uint8_t *           data)
{
    if (!r->error) {
        r->frames++;
        if (header->caplen > header->len || header->ts.tv_sec < 0 ||
            header->ts.tv_sec > INT64_MAX / 1000 - 1 ||
            header->ts.tv_usec < 0 || header->ts.tv_usec >= 1000000)
            r->malformed++;
        else
            frame(r, data, header->caplen,
                  (json_int_t) header->ts.tv_sec * 1000 +
                      header->ts.tv_usec / 1000);
    }
    return r->error;
}

static const char *result_error(const struct discovery_engine *r,
                                bool                           source_error)
{
    if (r->error)
        return r->error;
    // A quiet, valid source is different from a broken input. Only the
    // latter fails when there is nothing usable to publish.
    if ((source_error || r->malformed || r->skipped_vlan) &&
        r->frames == r->malformed + r->skipped_vlan)
        return "no readable capture frames";
    if (r->counts.limited && inventory_empty(r->inv))
        return "discovery capacity exceeded before finding any endpoints";
    return NULL;
}

json_t *discovery_snapshot(const struct discovery_engine *r)
{
    if (r->output == DISCOVERY_READS || result_error(r, false))
        return NULL;
    return result(r, false);
}

const char *discovery_finish(struct discovery_engine *r, bool source_error,
                             json_t **doc)
{
    *doc              = NULL;
    const char *error = result_error(r, source_error);
    if (error)
        return error;
    for (size_t i = 0; i < MAX_FLOWS; i++)
        finish_flow(r, &r->flows[i]);
    *doc = result(r, source_error);
    return *doc ? NULL : "cannot allocate discovery result";
}

void discovery_free(struct discovery_engine *r)
{
    if (r) {
        for (size_t i = 0; i < MAX_FLOWS; ++i)
            finish_flow(r, &r->flows[i]);
        inventory_free(r->inv);
        json_decref(r->log.reads);
        json_decref(r->log.registers);
        free(r);
    }
}

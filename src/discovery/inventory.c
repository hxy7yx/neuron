#include "inventory.h"
#include "register_store.h"
#include "worker.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { MAX_SERVICES = 256, MAX_BLOCKS = 512, TIMING_WINDOW = 128 };

struct service {
    struct peer peer;
    const char *protocol;
    bool        mixed, units[256];
    int64_t     first, last;
    uint64_t    success, exceptions;
};

struct timing {
    int64_t request, response;
};

struct block {
    const struct service *service;
    struct peer           client;
    uint64_t              connection;
    const char *          protocol, *area;
    uint8_t               unit, function;
    uint32_t              start, count;
    int64_t               first, last;
    uint64_t              success, exceptions, codes[256];
    bool                  closed;
    struct timing         timings[TIMING_WINDOW];
    struct register_block previous;
};

struct inventory {
    struct service services[MAX_SERVICES];
    size_t         n_services, n_blocks;
    uint64_t       evicted;
    bool           detail;
    struct block   blocks[];
};

struct inventory *inventory_new(bool detail)
{
    size_t bytes = sizeof(struct inventory);
    if (detail)
        bytes += sizeof(struct block) * MAX_BLOCKS;
    struct inventory *inv = calloc(1, bytes);
    if (inv)
        inv->detail = detail;
    return inv;
}

void inventory_free(struct inventory *inv)
{
    free(inv);
}

bool inventory_empty(const struct inventory *inv)
{
    return !inv->n_services;
}

void service_seen(struct service *s, int64_t at)
{
    if (at < s->first)
        s->first = at;
    if (at > s->last)
        s->last = at;
}

struct service *inventory_service(struct inventory *inv, struct peer peer,
                                  int64_t at)
{
    for (size_t i = 0; i < inv->n_services; ++i) {
        struct service *s = &inv->services[i];
        if (s->peer.ip == peer.ip && s->peer.port == peer.port) {
            service_seen(s, at);
            return s;
        }
    }
    if (inv->n_services == MAX_SERVICES)
        return NULL;
    struct service *s = &inv->services[inv->n_services++];
    s->peer           = peer;
    s->first = s->last = at;
    return s;
}

void inventory_close_connection(struct inventory *inv, uint64_t connection)
{
    for (size_t i = 0; i < inv->n_blocks; ++i)
        if (inv->blocks[i].connection == connection)
            inv->blocks[i].closed = true;
}

// Connection IDs are unique within the capture. Never mix intervals across
// reconnects, even if the client reuses its old source port.
static struct block *find_block(struct inventory *inv, struct service *s,
                                struct peer client, uint64_t connection,
                                const char *                  protocol,
                                const struct discovery_event *e)
{
    for (size_t i = 0; i < inv->n_blocks; ++i) {
        struct block *b = &inv->blocks[i];
        if (b->connection == connection && b->unit == e->unit &&
            b->function == e->function && b->start == e->start &&
            b->count == e->count && !strcmp(b->area, e->area))
            return b;
    }
    struct block *b = NULL;
    if (inv->n_blocks < MAX_BLOCKS)
        b = &inv->blocks[inv->n_blocks++];
    else {
        // Reuse only closed detail rows. Endpoint and host totals span the
        // whole session, and active sampling windows are never overwritten.
        for (size_t i = 0; i < inv->n_blocks; ++i) {
            struct block *item = &inv->blocks[i];
            if (item->closed && (!b || item->last < b->last))
                b = item;
        }
        if (!b)
            return NULL;
        memset(b, 0, sizeof(*b));
        inv->evicted++;
    }
    b->service    = s;
    b->client     = client;
    b->connection = connection;
    b->protocol   = protocol;
    b->area       = e->area;
    b->function   = e->function;
    b->unit       = e->unit;
    b->start      = e->start;
    b->count      = e->count;
    b->first      = e->request_at;
    b->last       = e->response_at;
    return b;
}

bool inventory_observe(struct inventory *inv, struct register_store *store,
                       struct service *s, struct peer client,
                       uint64_t connection, const char *protocol,
                       const struct discovery_event *e)
{
    if (!s->protocol)
        s->protocol = protocol;
    else if (strcmp(s->protocol, protocol))
        s->mixed = true;
    service_seen(s, e->request_at);
    service_seen(s, e->response_at);
    s->units[e->unit] = true;
    if (e->exception)
        s->exceptions++;
    else
        s->success++;
    if (!inv->detail)
        return true;
    struct block *b = find_block(inv, s, client, connection, protocol, e);
    // A full block list still allows the latest raw sample to be retained.
    register_store_observe(store, b ? &b->previous : NULL, s->peer, client,
                           connection, e);
    if (!b)
        return false;
    if (e->request_at < b->first)
        b->first = e->request_at;
    if (e->response_at > b->last)
        b->last = e->response_at;
    size_t i      = (b->success + b->exceptions) % TIMING_WINDOW;
    b->timings[i] = (struct timing) { e->request_at, e->response_at };
    if (e->exception) {
        b->exceptions++;
        b->codes[e->exception]++;
    } else
        b->success++;
    return true;
}

static int compare_time(const void *a, const void *b)
{
    int64_t x = *(const int64_t *) a, y = *(const int64_t *) b;
    return (x > y) - (x < y);
}

static json_t *median(int64_t *values, size_t n)
{
    if (!n)
        return json_null();
    qsort(values, n, sizeof(*values), compare_time);
    int64_t low = values[(n - 1) / 2], high = values[n / 2];
    if ((high - low) % 2)
        return json_real(low + (high - low) / 2.0);
    return json_integer(low + (high - low) / 2);
}

static json_t *render_block(const struct block *b)
{
    uint64_t count = b->success + b->exceptions;
    size_t   n     = count > TIMING_WINDOW ? TIMING_WINDOW : (size_t) count;
    if (!n)
        return NULL;
    int64_t intervals[TIMING_WINDOW], latencies[TIMING_WINDOW];
    for (size_t i = 0; i < n; ++i) {
        intervals[i] = b->timings[i].request;
        latencies[i] = b->timings[i].response - b->timings[i].request;
    }
    // Pipelined requests may complete out of order. Sort by request time
    // before taking differences. RTT always comes from the paired response.
    qsort(intervals, n, sizeof(*intervals), compare_time);
    for (size_t i = 1; i < n; ++i)
        intervals[i - 1] = intervals[i] - intervals[i - 1];
    json_t *row = json_pack(
        "{s:i,s:s,s:I,s:I,s:I,s:I,s:I,s:I,s:i,s:o,s:o,s:{}}", "function",
        (int) b->function, "area", b->area, "start", (json_int_t) b->start,
        "count", (json_int_t) b->count, "first_seen", (json_int_t) b->first,
        "last_seen", (json_int_t) b->last, "matched_reads",
        (json_int_t) b->success, "exceptions", (json_int_t) b->exceptions,
        "timing_samples", (int) n, "poll_interval_ms", median(intervals, n - 1),
        "response_time_ms", median(latencies, n), "exception_codes");
    if (!row)
        return NULL;
    for (unsigned i = 1; i < 256; ++i) {
        if (!b->codes[i])
            continue;
        char code[4];
        snprintf(code, sizeof(code), "%u", i);
        if (json_object_set_new(json_object_get(row, "exception_codes"), code,
                                json_integer(b->codes[i]))) {
            json_decref(row);
            return NULL;
        }
    }
    return row;
}

static const char *address(uint32_t ip, char buf[INET_ADDRSTRLEN])
{
    struct in_addr value = { .s_addr = htonl(ip) };
    return inet_ntop(AF_INET, &value, buf, INET_ADDRSTRLEN);
}

static json_t *summary(const struct service *s, bool detail)
{
    char    ip[INET_ADDRSTRLEN];
    json_t *row = json_pack("{s:s,s:i,s:s,s:s?}", "ip", address(s->peer.ip, ip),
                            "port", (int) s->peer.port, "port_state", "open",
                            "protocol", s->mixed ? NULL : s->protocol);
    if (!row || !detail)
        return row;
    if (json_object_set_new(row, "units", json_array()) ||
        json_object_set_new(row, "matched_reads", json_integer(s->success)) ||
        json_object_set_new(row, "exceptions", json_integer(s->exceptions)))
        goto fail;
    for (unsigned i = 0; i < 256; ++i)
        if (s->units[i] &&
            json_array_append_new(json_object_get(row, "units"),
                                  json_integer(i)))
            goto fail;
    return row;
fail:
    json_decref(row);
    return NULL;
}

// The tree is materialized once at seal time. All live state is held in
// bounded arrays above, independent of the number of polls.
static json_t *group(json_t *parent, const char *key, json_t *id,
                     const char *children, int64_t first, int64_t last,
                     uint64_t success, uint64_t exceptions)
{
    if (!id)
        return NULL;
    size_t  i;
    json_t *node;
    json_array_foreach(parent, i, node)
    {
        if (!json_equal(json_object_get(node, key), id))
            continue;
        json_decref(id);
        json_t *lo     = json_object_get(node, "first_seen"),
               *hi     = json_object_get(node, "last_seen");
        json_t *reads  = json_object_get(node, "matched_reads"),
               *errors = json_object_get(node, "exceptions");
        if (first < json_integer_value(lo))
            json_integer_set(lo, first);
        if (last > json_integer_value(hi))
            json_integer_set(hi, last);
        json_integer_set(reads,
                         json_integer_value(reads) + (json_int_t) success);
        json_integer_set(errors,
                         json_integer_value(errors) + (json_int_t) exceptions);
        return node;
    }
    node = json_pack("{s:o,s:I,s:I,s:I,s:I,s:[]}", key, id, "first_seen",
                     (json_int_t) first, "last_seen", (json_int_t) last,
                     "matched_reads", (json_int_t) success, "exceptions",
                     (json_int_t) exceptions, children);
    if (!node || json_array_append_new(parent, node))
        return NULL;
    return node;
}

static int add_block(json_t *units, const struct block *b)
{
    char    ip[INET_ADDRSTRLEN];
    json_t *unit = group(units, "unit", json_integer(b->unit), "clients",
                         b->first, b->last, b->success, b->exceptions);
    if (!unit)
        return -1;
    json_t *client =
        group(json_object_get(unit, "clients"), "ip",
              json_string(address(b->client.ip, ip)), "connections", b->first,
              b->last, b->success, b->exceptions);
    if (!client)
        return -1;
    json_t *conn = group(json_object_get(client, "connections"), "connection",
                         json_integer(b->connection), "blocks", b->first,
                         b->last, b->success, b->exceptions);
    if (!conn)
        return -1;
    if (!json_object_get(conn, "port") &&
        (json_object_set_new(conn, "port", json_integer(b->client.port)) ||
         json_object_set_new(conn, "protocol", json_string(b->protocol))))
        return -1;
    return json_array_append_new(json_object_get(conn, "blocks"),
                                 render_block(b));
}

static json_t *render_hosts(const struct inventory *inv, size_t blocks)
{
    json_t *hosts = json_array();
    if (!hosts)
        return NULL;
    for (size_t i = 0; i < inv->n_services; ++i) {
        const struct service *s = &inv->services[i];
        char                  ip[INET_ADDRSTRLEN];
        json_t *              host =
            group(hosts, "ip", json_string(address(s->peer.ip, ip)), "services",
                  s->first, s->last, s->success, s->exceptions);
        if (!host)
            goto fail;
        json_t *service = json_pack(
            "{s:i,s:s,s:s?,s:I,s:I,s:I,s:I,s:[]}", "port", (int) s->peer.port,
            "transport", "tcp", "protocol", s->mixed ? NULL : s->protocol,
            "first_seen", (json_int_t) s->first, "last_seen",
            (json_int_t) s->last, "matched_reads", (json_int_t) s->success,
            "exceptions", (json_int_t) s->exceptions, "units");
        if (!service ||
            json_array_append_new(json_object_get(host, "services"), service))
            goto fail;
        if (s->mixed &&
            json_object_set_new(service, "multiple_protocols", json_true()))
            goto fail;
        for (size_t j = 0; j < blocks; ++j) {
            const struct block *b = &inv->blocks[j];
            if (b->service == s &&
                add_block(json_object_get(service, "units"), b))
                goto fail;
        }
    }
    return hosts;
fail:
    json_decref(hosts);
    return NULL;
}

int inventory_render(const struct inventory *inv, json_t *doc)
{
    json_t *devices = json_object_get(doc, "devices");
    for (size_t i = 0; i < inv->n_services; ++i)
        if (json_array_append_new(devices,
                                  summary(&inv->services[i], inv->detail)))
            return -1;
    if (!inv->detail)
        return 0;
    if (inv->evicted &&
        (json_object_set_new(doc, "partial", json_true()) ||
         json_object_set_new(json_object_get(doc, "diagnostics"),
                             "evicted_blocks", json_integer(inv->evicted))))
        return -1;
    // Reserve room for source/drop metadata. Keep every endpoint and trim
    // only detail rows if a highly fragmented inventory reaches the IPC cap.
    size_t blocks = inv->n_blocks;
    for (;;) {
        if (json_object_set_new(doc, "hosts", render_hosts(inv, blocks)))
            return -1;
        size_t bytes = json_dumpb(doc, NULL, 0, JSON_COMPACT);
        if (!bytes)
            return -1;
        if (bytes <= DISCOVERY_OUTPUT_MAX - 1024)
            return 0;
        if (!blocks)
            return -1;
        blocks /= 2;
        if (json_object_set_new(doc, "partial", json_true()) ||
            json_object_set_new(json_object_get(doc, "diagnostics"),
                                "truncated_blocks",
                                json_integer(inv->n_blocks - blocks)))
            return -1;
    }
}

#include "register_query.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

bool register_parse(json_t *request, struct register_request *query,
                    bool optional_area)
{
    const char *   device, *area = NULL;
    struct in_addr ip;
    json_int_t     id, port, unit, start = 0, limit = 64, revision = 0;
    int            changed = 0;
    if (!request ||
        json_unpack_ex(request, NULL, JSON_STRICT,
                       "{s:I,s:s,s:I,s:I,s?:s,s?:I,s?:I,s?:I,s?:b}", "session",
                       &id, "device", &device, "port", &port, "unit", &unit,
                       "area", &area, "start", &start, "limit", &limit,
                       "revision", &revision, "changed_only", &changed) ||
        id < 1 || inet_pton(AF_INET, device, &ip) != 1 || port < 1 ||
        port > UINT16_MAX || unit < 0 || unit > UINT8_MAX || start < 0 ||
        start > UINT16_MAX || limit < 1 || limit > DISCOVERY_REGISTER_PAGE ||
        (!area && !optional_area) ||
        (json_object_get(request, "revision") && revision < 1))
        return false;
    unsigned i = REGISTER_NONE;
    if (area) {
        for (i = REGISTER_COIL; i <= REGISTER_INPUT; ++i)
            if (!strcmp(area, discovery_area_name(i)))
                break;
        if (i > REGISTER_INPUT)
            return false;
    }
    *query = (struct register_request) { .session      = id,
                                         .revision     = revision,
                                         .device       = ntohl(ip.s_addr),
                                         .port         = port,
                                         .unit         = unit,
                                         .area         = i,
                                         .start        = start,
                                         .limit        = limit,
                                         .changed_only = changed };
    return true;
}

void register_select(const struct discovery_registers *table,
                     const struct register_request *   query,
                     struct register_page *            page)
{
    page->count = page->total = 0;
    page->next                = -1;
    page->partial             = table->header.partial;
    page->dropped_samples     = table->header.dropped_samples;
    for (size_t i = 0; i < table->header.count; ++i) {
        const struct discovery_register *r = &table->rows[i];
        if (r->device != query->device || r->port != query->port ||
            r->unit != query->unit || r->area != query->area ||
            (query->changed_only && !r->changes))
            continue;
        ++page->total;
        if (r->address < query->start)
            continue;
        if (page->count < query->limit && page->count < DISCOVERY_REGISTER_PAGE)
            page->rows[page->count++] = *r;
        else if (page->next < 0)
            page->next = r->address;
    }
}

static const char *address(uint32_t ip, char *buf)
{
    struct in_addr addr = { .s_addr = htonl(ip) };
    return inet_ntop(AF_INET, &addr, buf, INET_ADDRSTRLEN);
}

json_t *register_raw(unsigned area, uint16_t value)
{
    if (area <= REGISTER_DISCRETE)
        return json_integer(value);
    char word[5];
    snprintf(word, sizeof(word), "%04X", (unsigned) value);
    return json_string(word);
}

static json_t *render_register(const struct discovery_register *r)
{
    char    client[INET_ADDRSTRLEN];
    json_t *row = json_pack(
        "{s:i,s:o,s:I,s:I,s:o,s:I,s:I,s:I,s:i,s:i}", "address",
        (int) r->address, "raw", register_raw(r->area, r->raw), "raw_at",
        (json_int_t) r->raw_at, "first_seen", (json_int_t) r->first_seen,
        "last_change", r->changes ? json_integer(r->last_change) : json_null(),
        "samples", (json_int_t) r->samples, "steps", (json_int_t) r->steps,
        "changes", (json_int_t) r->changes, "min", (int) r->min, "max",
        (int) r->max);
    if (row &&
        json_object_set_new(
            row, "evidence",
            json_pack("{s:I,s:I,s:s,s:i,s:i,s:i,s:i,s:i,s:I}", "response_id",
                      (json_int_t) r->response_id, "connection",
                      (json_int_t) r->connection, "client",
                      address(r->client, client), "client_port",
                      (int) r->client_port, "transaction", (int) r->transaction,
                      "function", (int) r->area, "start", (int) r->start,
                      "count", (int) r->count, "request_at",
                      (json_int_t)(r->raw_at - r->latency_ms)))) {
        json_decref(row);
        return NULL;
    }
    return row;
}

json_t *register_render(const struct register_request *query,
                        const struct register_page *   page)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    char    device[INET_ADDRSTRLEN];
    json_t *doc = json_pack(
        "{s:I,s:I,s:s,s:s,s:I,s:b,s:I,s:b,s:I,"
        "s:s,s:i,s:i,s:s,s:b,s:I,s:o,s:[]}",
        "now", (json_int_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000, "session",
        query->session, "source", page->live ? "live" : "file", "state",
        page->state, "revision", page->revision, "final", page->final,
        "published_at", page->published_at, "partial", page->partial,
        "dropped_samples", (json_int_t) page->dropped_samples, "device",
        address(query->device, device), "port", (int) query->port, "unit",
        (int) query->unit, "area", discovery_area_name(query->area),
        "changed_only", query->changed_only, "total", (json_int_t) page->total,
        "next", page->next < 0 ? json_null() : json_integer(page->next),
        "registers");
    if (!doc)
        return NULL;
    json_t *rows = json_object_get(doc, "registers");
    for (size_t i = 0; i < page->count; ++i) {
        if (json_array_append_new(rows, render_register(&page->rows[i]))) {
            json_decref(doc);
            return NULL;
        }
    }
    return doc;
}

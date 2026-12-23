#include "read_log.h"
#include <arpa/inet.h>
#include <stdio.h>

enum { MAX_READS = 8192, MAX_POINTS = 65536 };

static const char *ip_text(struct peer peer, char buf[INET_ADDRSTRLEN])
{
    struct in_addr addr = { .s_addr = htonl(peer.ip) };
    return inet_ntop(AF_INET, &addr, buf, INET_ADDRSTRLEN);
}

// The CLI retains the individual read events. Offset is relative to the area.
static bool remember(struct read_log *log, const char *ip, uint16_t port,
                     const struct discovery_event *e, unsigned offset,
                     json_t *raw)
{
    char key[96];
    int  n = snprintf(key, sizeof(key), "%s:%u/%u/%s/%u", ip, (unsigned) port,
                     (unsigned) e->unit, e->area, offset);
    if (n < 0 || (size_t) n >= sizeof(key))
        return false;
    json_t *point = json_object_get(log->registers, key);
    if (!point) {
        point =
            json_pack("{s:s,s:i,s:i,s:s,s:I,s:O,s:I,s:i}", "device", ip, "port",
                      (int) port, "unit", (int) e->unit, "area", e->area,
                      "offset", (json_int_t) offset, "raw", raw, "observed_at",
                      (json_int_t) e->response_at, "samples", 1);
        return point && !json_object_set_new(log->registers, key, point);
    }
    json_t *samples = json_object_get(point, "samples");
    if (json_integer_set(samples, json_integer_value(samples) + 1))
        return false;
    json_t *observed = json_object_get(point, "observed_at");
    if (e->response_at < json_integer_value(observed))
        return true;
    return !json_object_set(point, "raw", raw) &&
        !json_integer_set(observed, e->response_at);
}

bool read_log_append(struct read_log *log, struct peer server,
                     struct peer client, const struct discovery_event *e,
                     struct discovery_counts *counts)
{
    if (e->encoding == DATA_NONE)
        return true;
    if (json_array_size(log->reads) >= MAX_READS ||
        e->count > MAX_POINTS - log->points) {
        counts->limited++;
        return true;
    }
    bool bits = e->encoding == DATA_BITS_LSB;
    if (!e->data || !e->count || e->start > UINT32_MAX - (e->count - 1) ||
        (bits ? (e->count + 7) / 8 : 2 * e->count) != e->size)
        return false;
    char    ip[INET_ADDRSTRLEN], client_ip[INET_ADDRSTRLEN];
    json_t *read = json_pack(
        "{s:s,s:i,s:s,s:i,s:I,s:i,s:s,s:I,s:I,s:I,s:I,s:[]}", "device",
        ip_text(server, ip), "port", (int) server.port, "client",
        ip_text(client, client_ip), "client_port", (int) client.port,
        "transaction", (json_int_t) e->transaction, "unit", (int) e->unit,
        "area", e->area, "start", (json_int_t) e->start, "count",
        (json_int_t) e->count, "request_at", (json_int_t) e->request_at,
        "response_at", (json_int_t) e->response_at, "raw");
    if (!read)
        return false;
    json_t *raw = json_object_get(read, "raw");
    for (uint32_t i = 0; i < e->count; ++i) {
        uint16_t raw_value = discovery_value_at(e->data, bits, i);
        json_t * value;
        if (bits)
            value = json_integer(raw_value);
        else {
            char word[5];
            snprintf(word, sizeof(word), "%04X", (unsigned) raw_value);
            value = json_string(word);
        }
        if (!value || json_array_append_new(raw, value) ||
            !remember(log, ip, server.port, e, e->start + i, value)) {
            json_decref(read);
            return false;
        }
    }
    if (json_array_append_new(log->reads, read))
        return false;
    log->points += e->count;
    return true;
}

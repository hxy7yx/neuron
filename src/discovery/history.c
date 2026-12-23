#include "history.h"
#include "storage.h"
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <time.h>

// Remove only the fields owned by this view. The strict common parser then
// rejects unknown keys and enforces the same locator rules as /registers.
bool history_parse(enum discovery_view view, json_t *request,
                   struct history_query *q)
{
    if (!json_is_object(request) || json_object_get(request, "changed_only") ||
        (view != DISCOVERY_SNAPSHOT && json_object_get(request, "start")))
        return false;
    q->view      = view;
    json_t *base = json_copy(request);
    if (!base)
        return false;
    json_t *archive = json_object_get(request, "archive");
    if (archive && !json_is_boolean(archive)) {
        json_decref(base);
        return false;
    }
    q->archive = json_is_true(archive);
    json_object_del(base, "archive");
    bool ok = false;
    switch (view) {
    case DISCOVERY_SNAPSHOT:
        ok    = !json_unpack(request, "{s:I}", "at", &q->from) && q->from >= 0;
        q->to = q->from;
        json_object_del(base, "at");
        break;
    case DISCOVERY_CHANGES:
        ok = !json_unpack(request, "{s:I,s:I,s?:I}", "from", &q->from, "to",
                          &q->to, "cursor", &q->cursor) &&
            q->from >= 0 && q->from <= q->to && q->cursor >= 0 &&
            q->cursor <= DISCOVERY_SAMPLE_MAX &&
            (!q->cursor || json_object_get(request, "revision"));
        json_object_del(base, "from");
        json_object_del(base, "to");
        json_object_del(base, "cursor");
        break;
    case DISCOVERY_MATCH:
        ok = !json_object_get(request, "limit") && match_parse(request, q);
        json_object_del(base, "readings");
        json_object_del(base, "same_point");
        json_object_del(base, "scales");
        json_object_del(base, "window_ms");
        json_object_del(base, "tolerance");
        break;
    default:
        break;
    }
    ok = ok && register_parse(base, &q->filter, view != DISCOVERY_SNAPSHOT);
    json_decref(base);
    return ok &&
        (view != DISCOVERY_MATCH || !q->filter.area ||
         q->filter.area >= REGISTER_HOLDING);
}

struct point_at {
    struct discovery_sample last;
    int64_t                 changed_at;
    bool                    changed, observed, gap;
};

static void observe_at(struct point_at *p, const struct discovery_sample *s,
                       int64_t at)
{
    if (s->at <= at) {
        if (!p->last.response_id || discovery_chronological(&p->last, s) < 0)
            p->last = *s;
        if (s->kind == SAMPLE_STEP && s->raw != s->previous &&
            s->at >= p->changed_at) {
            p->changed_at = s->at;
            p->changed    = true;
        }
        if (s->at == at)
            p->observed = true;
    } else if (s->prior_at < at) {
        // The later sample may prove continuity but never supply a value.
        if (s->kind == SAMPLE_STEP)
            p->observed = true;
        if (s->kind == SAMPLE_GAP)
            p->gap = true;
    }
}

static int snapshot(json_t *doc, const struct history_query *q,
                    const struct discovery_registers *table,
                    struct point_at *                 points)
{
    const int64_t at = q->from;
    for (size_t i = 0; i < table->header.samples; ++i) {
        const struct discovery_sample *s = table->history + i;
        observe_at(points + s->index, s, at);
    }
    json_t *values = json_array();
    int     total = 0, next = -1, rc = -1;
    bool    gap = false, missing = false;
    if (!values)
        goto done;
    for (size_t i = 0; i < table->header.count; ++i) {
        const struct discovery_register *r = table->rows + i;
        const struct point_at *          p = points + i;
        if (!history_selected(&q->filter, r) || r->first_seen > at)
            continue;
        gap |= p->gap;
        // A quiet address may have fallen out of the ring. Its latest
        // observation remains authoritative only at or after its raw_at.
        bool latest = r->raw_at <= at;
        if (!latest && !p->last.response_id) {
            // A slower point may need an evicted predecessor even when the
            // target time itself is newer than the global eviction boundary.
            missing = true;
            continue;
        }
        ++total;
        if (r->address < q->filter.start)
            continue;
        if (json_array_size(values) == q->filter.limit) {
            if (next < 0)
                next = r->address;
            continue;
        }
        int64_t  stamp   = latest ? r->raw_at : p->last.at;
        uint16_t raw     = latest ? r->raw : p->last.raw;
        uint64_t id      = latest ? r->response_id : p->last.response_id;
        json_t * changed = r->changes && r->last_change <= at
            ? json_integer(r->last_change)
            : p->changed ? json_integer(p->changed_at) : json_null();
        json_t *row = json_pack(
            "{s:i,s:o,s:I,s:o,s:b,s:b,s:I}", "address", (int) r->address, "raw",
            register_raw(r->area, raw), "observed_at", (json_int_t) stamp,
            "changed_at", changed, "observed", stamp == at || p->observed,
            "in_gap", p->gap, "response_id", (json_int_t) id);
        if (json_array_append_new(values, row))
            goto done;
    }
    if (json_object_set(doc, "values", values) ||
        json_object_set_new(doc, "at", json_integer(at)) ||
        json_object_set_new(doc, "total", json_integer(total)) ||
        json_object_set_new(doc, "next",
                            next < 0 ? json_null() : json_integer(next)) ||
        (missing &&
         (json_object_set_new(doc, "history_truncated", json_true()) ||
          json_object_set_new(doc, "partial", json_true()))) ||
        ((gap || missing) && json_object_set_new(doc, "in_gap", json_true())))
        goto done;
    rc = 0;
done:
    json_decref(values);
    return rc;
}

static int changes(json_t *doc, const struct history_query *q,
                   const struct discovery_registers *table)
{
    if (json_object_set_new(doc, "events", json_array()) ||
        json_object_set_new(doc, "from", json_integer(q->from)) ||
        json_object_set_new(doc, "to", json_integer(q->to)))
        return -1;
    json_t *events = json_object_get(doc, "events");
    int     total  = 0;
    bool    gap    = false;
    for (size_t i = 0; i < table->header.samples; ++i) {
        const struct discovery_sample *  s = table->history + i;
        const struct discovery_register *r = table->rows + s->index;
        if (!history_selected(&q->filter, r))
            continue;
        bool interrupted = s->kind == SAMPLE_GAP;
        if (interrupted && s->prior_at < q->to && s->at > q->from)
            gap = true;
        if (s->at < q->from || s->at > q->to ||
            (!interrupted && (s->kind != SAMPLE_STEP || s->raw == s->previous)))
            continue;
        if (total++ < q->cursor || json_array_size(events) >= q->filter.limit)
            continue;
        json_t *event = json_pack(
            "{s:I,s:s,s:s,s:i,s:I,s:o,s:I}", "at", (json_int_t) s->at, "kind",
            interrupted ? "gap" : "value", "area", discovery_area_name(r->area),
            "address", (int) r->address, "prior_at", (json_int_t) s->prior_at,
            "raw", register_raw(r->area, s->raw), "response_id",
            (json_int_t) s->response_id);
        if (!event ||
            (!interrupted &&
             json_object_set_new(event, "prev",
                                 register_raw(r->area, s->previous)))) {
            json_decref(event);
            return -1;
        }
        if (json_array_append_new(events, event))
            return -1;
    }
    json_int_t next = q->cursor + (json_int_t) json_array_size(events);
    return (gap && json_object_set_new(doc, "in_gap", json_true())) ||
        json_object_set_new(doc, "total", json_integer(total)) ||
        json_object_set_new(doc, "next",
                            next < total ? json_integer(next) : json_null());
}

struct selection {
    const struct history_query *query;
    struct discovery_registers *table;
    struct point_at *           points;
    size_t                      used;
};

static bool intersects(const struct discovery_sample *s, int64_t from,
                       int64_t to)
{
    return (s->at >= from && s->at <= to) ||
        (s->kind == SAMPLE_GAP && s->prior_at < to && s->at > from);
}

static int select_sample(void *arg, const struct discovery_sample *s)
{
    struct selection *               sel = arg;
    const struct history_query *     q   = sel->query;
    const struct discovery_register *row = sel->table->rows + s->index;
    if (!history_selected(&q->filter, row))
        return 0;
    if (q->view == DISCOVERY_SNAPSHOT) {
        observe_at(sel->points + s->index, s, q->from);
        return 0;
    }
    if (q->view == DISCOVERY_CHANGES) {
        if (!intersects(s, q->from, q->to) ||
            (s->kind != SAMPLE_GAP &&
             (s->kind != SAMPLE_STEP || s->previous == s->raw)))
            return 0;
    } else {
        if (row->area < REGISTER_HOLDING || s->at < q->from)
            return 0;
        size_t i = 0;
        while (i < q->count &&
               !intersects(s, q->readings[i].from, q->readings[i].to))
            ++i;
        if (i == q->count)
            return 0;
    }
    if (sel->used == DISCOVERY_SAMPLE_MAX)
        return E2BIG;
    sel->table->history[sel->used++] = *s;
    return 0;
}

// Compact the private copy in place, then stream earlier pages through the
// same bounded filter. Never allocate a whole session or truncate a ranking.
static int extend_history(int dir, struct selection *sel)
{
    static pthread_mutex_t reading = PTHREAD_MUTEX_INITIALIZER;
    if (pthread_mutex_trylock(&reading))
        return EAGAIN;
    struct discovery_registers *table = sel->table;
    if (!sel->points)
        for (size_t i = 0; i < table->header.samples; ++i)
            select_sample(sel, table->history + i);
    uint64_t lost;
    int64_t  through;
    int      rc = archive_visit(dir, sel->query->filter.session, table,
                           select_sample, sel, &lost, &through);
    pthread_mutex_unlock(&reading);
    if (rc)
        return rc;
    table->header.evicted         = lost;
    table->header.evicted_through = through;
    if (!sel->points) {
        table->header.samples = sel->used;
        qsort(table->history, sel->used, sizeof(table->history[0]),
              discovery_chronological);
    }
    return 0;
}

static json_t *render(const struct history_query *q,
                      const struct history_view *view, struct point_at *points,
                      uint64_t available)
{
    const struct discovery_registers *      table = &view->table;
    const struct discovery_register_header *h     = &table->header;
    bool            truncated = h->evicted && q->from <= h->evicted_through;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    const struct register_request *filter = &q->filter;
    struct in_addr                 ip     = { .s_addr = htonl(filter->device) };
    char                           device[INET_ADDRSTRLEN];
    json_t *                       doc = json_pack(
        "{s:I,s:I,s:s,s:s,s:I,s:b,s:I,s:s,s:i,s:i,s:s?,s:b,s:I,s:i,s:I,s:o,s:b,"
        "s:b,s:s}",
        "now", (json_int_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000, "session",
        filter->session, "source", view->live ? "live" : "file", "state",
        view->state, "revision", view->revision, "final", view->final,
        "published_at", view->published_at, "device",
        inet_ntop(AF_INET, &ip, device, sizeof(device)), "port",
        (int) filter->port, "unit", (int) filter->unit, "area",
        discovery_area_name(filter->area), "partial", h->partial || truncated,
        "dropped_samples", (json_int_t) h->dropped_samples, "history_samples",
        (int) available, "history_evicted", (json_int_t) h->evicted,
        "evicted_through",
        h->evicted ? json_integer(h->evicted_through) : json_null(),
        "history_truncated", truncated, "in_gap", truncated, "clock_source",
        view->live ? "gateway" : "capture");
    if (!doc)
        return NULL;
    int rc = q->view == DISCOVERY_SNAPSHOT
        ? snapshot(doc, q, table, points)
        : q->view == DISCOVERY_CHANGES ? changes(doc, q, table)
                                       : match_render(doc, q, table);
    if (rc) {
        json_decref(doc);
        return NULL;
    }
    return doc;
}

json_t *history_render(const struct history_query *q, struct history_view *view,
                       int dir, int *error)
{
    struct selection sel = { .query = q, .table = &view->table };
    if (q->view == DISCOVERY_SNAPSHOT) {
        sel.points = calloc(DISCOVERY_REGISTER_MAX, sizeof(*sel.points));
        if (!sel.points) {
            *error = ENOMEM;
            return NULL;
        }
    }
    const struct discovery_register_header *h     = &view->table.header;
    uint64_t                                total = h->evicted + h->samples;
    if (q->archive && h->evicted)
        *error = extend_history(dir, &sel);
    json_t *doc =
        *error ? NULL : render(q, view, sel.points, total - h->evicted);
    free(sel.points);
    if (doc && json_object_set_new(doc, "archive", json_boolean(q->archive))) {
        json_decref(doc);
        return NULL;
    }
    return doc;
}

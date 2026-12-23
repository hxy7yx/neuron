#ifndef NEU_DISCOVERY_HISTORY_H
#define NEU_DISCOVERY_HISTORY_H
#include "register_query.h"
#include "session.h"

#define DISCOVERY_SCALE_MAX 4
#define DISCOVERY_WINDOW_MAX 60000

struct reading {
    const char *id; // borrowed from the request until rendering finishes
    double      value, tolerance;
    int64_t     at, from, to;
    uint64_t    value_bit;
};

struct history_query {
    enum discovery_view     view;
    bool                    archive, same_point;
    struct register_request filter;
    json_int_t              from, to, cursor;
    size_t                  count, scale_count;
    struct reading          readings[DISCOVERY_MATCH_MAX];
    double                  scales[DISCOVERY_SCALE_MAX];
};

struct history_view {
    json_int_t                 revision, published_at;
    bool                       live, final;
    const char *               state;
    struct discovery_registers table;
};

static inline bool history_selected(const struct register_request *  q,
                                    const struct discovery_register *r)
{
    return r->device == q->device && r->port == q->port && r->unit == q->unit &&
        (!q->area || r->area == q->area);
}

bool    history_parse(enum discovery_view view, json_t *request,
                      struct history_query *q);
json_t *history_render(const struct history_query *q, struct history_view *view,
                       int dir, int *error);
bool    match_parse(json_t *request, struct history_query *q);
int     match_render(json_t *doc, const struct history_query *q,
                     const struct discovery_registers *table);
#endif

#ifndef NEU_DISCOVERY_REGISTER_QUERY_H
#define NEU_DISCOVERY_REGISTER_QUERY_H

#include "registers.h"
#include <jansson.h>

struct register_request {
    json_int_t session, revision;
    uint32_t   device;
    uint16_t   port, start, limit;
    uint8_t    unit, area;
    bool       changed_only;
};

struct register_page {
    json_int_t                revision, published_at;
    const char *              state;
    bool                      live, final, partial;
    uint64_t                  dropped_samples;
    int                       next;
    size_t                    count, total;
    struct discovery_register rows[DISCOVERY_REGISTER_PAGE];
};

bool    register_parse(json_t *request, struct register_request *query,
                       bool optional_area);
json_t *register_raw(unsigned area, uint16_t value);
void    register_select(const struct discovery_registers *table,
                        const struct register_request *   query,
                        struct register_page *            page);
json_t *register_render(const struct register_request *query,
                        const struct register_page *   page);
#endif

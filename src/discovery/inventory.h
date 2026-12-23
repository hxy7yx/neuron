#ifndef NEU_DISCOVERY_INVENTORY_H
#define NEU_DISCOVERY_INVENTORY_H
#include "protocol.h"
#include <jansson.h>

struct peer {
    uint32_t ip;
    uint16_t port;
};

struct inventory;
struct service;
struct register_store;

struct inventory *inventory_new(bool detail);
void              inventory_free(struct inventory *inv);
struct service *  inventory_service(struct inventory *inv, struct peer peer,
                                    int64_t at);
void              service_seen(struct service *service, int64_t at);
void inventory_close_connection(struct inventory *inv, uint64_t connection);
bool inventory_observe(struct inventory *inv, struct register_store *store,
                       struct service *service, struct peer client,
                       uint64_t connection, const char *protocol,
                       const struct discovery_event *event);
bool inventory_empty(const struct inventory *inv);
int  inventory_render(const struct inventory *inv, json_t *doc);
#endif

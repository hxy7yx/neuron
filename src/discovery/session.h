#ifndef NEU_DISCOVERY_SESSION_H
#define NEU_DISCOVERY_SESSION_H
#include "upload.h"
#include "worker.h"
#include <jansson.h>
#include <stdbool.h>
#include <stddef.h>

struct discovery_import {
    size_t total;
    char   filename[256], network[65], request_id[65];
};

struct discovery_progress {
    json_int_t session;
    size_t     received, next_seq;
};

void    discovery_open(void);
bool    discovery_ready(void);
bool    discovery_storage_ready(void);
void    discovery_close(void);
int     discovery_start(int duration, const char *iface, const void *input,
                        size_t length, json_int_t *id);
int     discovery_import_start(const struct discovery_import *request,
                               struct discovery_progress *    progress);
int     discovery_import_chunk(json_int_t id, size_t seq, const char *data,
                               size_t length, struct discovery_progress *progress);
int     discovery_import_finish(json_int_t id, json_int_t *session);
json_t *discovery_sessions(json_int_t stop_id);
// after = -1 keeps the original whole-inventory response.
char *discovery_devices(json_int_t id, json_int_t after, int *error);
enum discovery_view {
    DISCOVERY_REGISTERS,
    DISCOVERY_SNAPSHOT,
    DISCOVERY_CHANGES,
    DISCOVERY_MATCH
};
json_t *discovery_query_points(enum discovery_view view, json_t *request,
                               int *error);
#endif

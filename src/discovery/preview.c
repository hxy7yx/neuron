#include "result_io.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

// Devices and hosts are append-only and in first-seen order. Replace an
// entire changed host, including detail removed by capacity trimming.
static char *changes(const json_t *previous, const json_t *doc)
{
    json_t *delta = json_copy((json_t *) doc);
    if (!delta)
        return NULL;
    const char *arrays[] = { "devices", "hosts" };
    char *      result   = NULL;
    for (size_t i = 0; i < 2; i++) {
        json_t *old  = json_object_get(previous, arrays[i]);
        json_t *rows = json_object_get(doc, arrays[i]);
        if (!json_is_array(old) || !json_is_array(rows) ||
            json_array_size(old) > json_array_size(rows) ||
            json_object_set_new(delta, arrays[i], json_array()))
            goto done;
        json_t *updates = json_object_get(delta, arrays[i]);
        for (size_t j = 0; j < json_array_size(rows); ++j) {
            json_t *item = json_array_get(rows, j);
            if (!json_equal(item, json_array_get(old, j)) &&
                json_array_append(updates, item))
                goto done;
        }
    }
    result = json_dumps(delta, JSON_COMPACT);
done:
    json_decref(delta);
    return result;
}

bool discovery_send_snapshot(int fd, const json_t *doc,
                             struct discovery_publisher *publisher)
{
    struct stat info;
    if (fstat(fd, &info) || info.st_size != 0)
        return false;
    if (!doc) {
        const char pulse = HEARTBEAT;
        return pwrite(fd, &pulse, 1, 0) == 1;
    }
    if (!json_is_object(doc))
        return false;
    char *body = json_dumps(doc, JSON_COMPACT);
    if (!body)
        return false;
    size_t size  = strlen(body);
    char * delta = publisher && publisher->previous
        ? changes(publisher->previous, doc)
        : NULL;
    size_t length = delta ? strlen(delta) : 0;
    char   marker = COMMITTED;
    off_t  offset = 1;
    bool   ok     = size <= DISCOVERY_BODY_MAX;
    if (ok && length && length <= DISCOVERY_DELTA_MAX &&
        1 + sizeof(struct discovery_header) + length + size <=
            DISCOVERY_OUTPUT_MAX) {
        struct discovery_header header = { publisher->revision,
                                           (uint32_t) length };
        marker                         = WITH_DELTA;
        ok = pwrite(fd, &header, sizeof(header), offset) == sizeof(header);
        offset += sizeof(header);
        ok = ok && pwrite(fd, delta, length, offset) == (ssize_t) length;
        offset += length;
    }
    // A partial write leaves byte zero clear until the entire record is ready.
    ok = ok && pwrite(fd, body, size, offset) == (ssize_t) size;
    // A failed register write must not stall inventory publication or expose
    // bytes left behind by the previous revision.
    if (ok && publisher && publisher->registers &&
        discovery_write_registers(publisher->registers_fd,
                                  json_is_true(json_object_get(doc, "partial")),
                                  publisher->registers))
        marker |= WITH_REGISTERS;
    ok = ok && pwrite(fd, &marker, 1, 0) == 1;
    free(body);
    free(delta);
    if (!ok)
        ftruncate(fd, 0);
    else if (publisher) {
        json_t *previous    = publisher->previous;
        publisher->previous = json_incref((json_t *) doc);
        publisher->revision++;
        json_decref(previous);
    }
    return ok;
}

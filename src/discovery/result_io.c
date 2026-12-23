#define _GNU_SOURCE
#include "result_io.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char *read_body(int fd, off_t offset, off_t length)
{
    if (length < 2 || length > DISCOVERY_BODY_MAX)
        return NULL;
    size_t size = (size_t) length;
    char * buf  = malloc(size + 1);
    if (!buf || pread(fd, buf, size, offset) != (ssize_t) size ||
        buf[0] != '{' || buf[size - 1] != '}' || memchr(buf, 0, size)) {
        free(buf);
        return NULL;
    }
    buf[size] = 0;
    return buf;
}

char *discovery_read_result(int fd, int registers_fd,
                            struct discovery_update *update)
{
    struct stat info;
    if (!update)
        return fstat(fd, &info) ? NULL : read_body(fd, 0, info.st_size);
    *update = (struct discovery_update) { 0 };
    char marker;
    if (pread(fd, &marker, 1, 0) != 1 || !marker)
        return NULL;
    char *buf = NULL;
    if (fstat(fd, &info) || info.st_size > DISCOVERY_OUTPUT_MAX)
        goto release;
    bool indexed = (marker & WITH_REGISTERS) != 0;
    marker &= ~WITH_REGISTERS;
    if (!indexed && marker == HEARTBEAT && info.st_size == 1)
        update->heartbeat = true;
    else if (marker == COMMITTED)
        buf = read_body(fd, 1, info.st_size - 1);
    else if (marker == WITH_DELTA) {
        struct discovery_header header;
        off_t                   offset = 1 + sizeof(header);
        if (pread(fd, &header, sizeof(header), 1) != sizeof(header) ||
            header.delta_size > DISCOVERY_DELTA_MAX || header.delta_size < 2 ||
            info.st_size < offset + header.delta_size + 2)
            goto release;
        buf = read_body(fd, offset + header.delta_size,
                        info.st_size - offset - header.delta_size);
        if (buf) {
            update->base  = header.base;
            update->delta = read_body(fd, offset, header.delta_size);
        }
    }
    if (buf && indexed)
        update->registers = discovery_read_registers(registers_fd);
release:
    // Only a committed record can be released. Never truncate a live writer.
    if (ftruncate(fd, 0)) {
        free(buf);
        free(update->delta);
        free(update->registers);
        *update = (struct discovery_update) { 0 };
        return NULL;
    }
    return buf;
}

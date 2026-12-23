// Test-only link wrapper around the actual southbound group poll. The fixture
// pre-creates the output in its private working directory. Record after the
// call so the file write is outside the measured interval.
#include "modbus_point.h"
#include "modbus_req.h"
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

static uint64_t monotonic_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

int __real_modbus_group_timer(neu_plugin_t *plugin, neu_plugin_group_t *group,
                              uint16_t max_byte);

int __wrap_modbus_group_timer(neu_plugin_t *plugin, neu_plugin_group_t *group,
                              uint16_t max_byte)
{
    uint64_t record[2] = { monotonic_ns(), 0 };
    int      rc        = __real_modbus_group_timer(plugin, group, max_byte);
    record[1]          = monotonic_ns() - record[0];
    int fd = open("polls.bin", O_WRONLY | O_CLOEXEC | O_APPEND | O_NOFOLLOW);
    if (fd < 0 || write(fd, record, sizeof(record)) != sizeof(record))
        perror("poll meter");
    if (fd >= 0)
        close(fd);
    return rc;
}

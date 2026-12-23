// Exercise the staging file, timeout and shutdown without network access.
#define _GNU_SOURCE
#include "discovery_chunk.h"

#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/vfs.h>
#include <unistd.h>

#define CHECK(expr)                                                    \
    do {                                                               \
        if (!(expr)) {                                                 \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); \
            exit(1);                                                   \
        }                                                              \
    } while (0)

static enum {
    NORMAL,
    LOW_DISK,
    FULL_DISK,
    SLOW_WRITE,
    SHORT_WRITE,
    INTERRUPTED_READ,
    SHORT_READ,
    MISSING_BYTES
} scenario;
static pthread_barrier_t barrier;

int __real_fstatfs(int fd, struct statfs *fs);
int __wrap_fstatfs(int fd, struct statfs *fs)
{
    int rc = __real_fstatfs(fd, fs);
    if (!rc && scenario == LOW_DISK)
        fs->f_bavail = 0;
    return rc;
}

ssize_t __real_pwrite(int fd, const void *bytes, size_t size, off_t off);
ssize_t __wrap_pwrite(int fd, const void *bytes, size_t size, off_t off)
{
    if (scenario == FULL_DISK) {
        if (!off)
            return __real_pwrite(fd, bytes, 1, off);
        errno = ENOSPC;
        return -1;
    }
    if (scenario == SLOW_WRITE) {
        pthread_barrier_wait(&barrier);
        pthread_barrier_wait(&barrier);
    }
    return __real_pwrite(fd, bytes, scenario == SHORT_WRITE ? 1 : size, off);
}

ssize_t __real_pread(int fd, void *bytes, size_t size, off_t off);
ssize_t __wrap_pread(int fd, void *bytes, size_t size, off_t off)
{
    if (scenario == INTERRUPTED_READ) {
        scenario = SHORT_READ;
        errno    = EINTR;
        return -1;
    }
    if (scenario == MISSING_BYTES)
        return 0;
    return __real_pread(fd, bytes, scenario == SHORT_READ ? 1 : size, off);
}

static int descriptors(void)
{
    DIR *dir = opendir("/proc/self/fd");
    CHECK(dir);
    int count = 0;
    while (readdir(dir))
        ++count;
    closedir(dir);
    return count;
}

static void wait_state(json_int_t id, const char *state, const char *reason)
{
    for (int i = 0; i < 200; ++i) {
        json_t *doc = discovery_sessions(0);
        json_t *row = json_array_get(json_object_get(doc, "sessions"), 0);
        CHECK(json_integer_value(json_object_get(row, "session")) == id);
        if (!strcmp(json_string_value(json_object_get(row, "state")), state)) {
            if (reason)
                CHECK(!strcmp(json_string_value(json_object_get(row, "reason")),
                              reason));
            json_decref(doc);
            return;
        }
        json_decref(doc);
        usleep(10000);
    }
    CHECK(0);
}

static void *send_chunk(void *data)
{
    struct discovery_progress p;
    CHECK(discovery_import_chunk(*(json_int_t *) data, 0, "YWJj", 4, &p) ==
          ECANCELED);
    return NULL;
}

static void check_stage(void)
{
    struct discovery_upload *stage;
    CHECK(discovery_upload_open(0, &stage) == EINVAL);
    CHECK(discovery_upload_open(DISCOVERY_FILE_MAX + 1, &stage) == EINVAL);
    CHECK(!discovery_upload_open(5, &stage));
    scenario = SHORT_WRITE;
    size_t size;
    CHECK(!discovery_upload_append(stage, 0, "YWJj", 4, false, &size) &&
          size == 3);
    CHECK(!discovery_upload_append(stage, 3, "YWJj", 4, true, &size) && !size);
    CHECK(discovery_upload_append(stage, 3, "YWJk", 4, true, &size) == EEXIST);
    CHECK(!discovery_upload_append(stage, 3, "ZGU=", 4, false, &size) &&
          size == 2);
    scenario = INTERRUPTED_READ;
    CHECK(!discovery_upload_append(stage, 5, "ZGU=", 4, true, &size) && !size);
    CHECK(scenario == SHORT_READ);
    CHECK(discovery_upload_append(stage, 5, "YWI=", 4, true, &size) == EEXIST);
    scenario = NORMAL;
    CHECK(discovery_upload_append(stage, 5, "Zg==", 4, false, &size) == EINVAL);
    uint8_t hash[DISCOVERY_SHA256_SIZE], expected[DISCOVERY_SHA256_SIZE];
    int     fd = discovery_upload_finish(stage, hash);
    CHECK(fd >= 0);
    discovery_upload_free(stage);
    CHECK(!discovery_digest("abcde", 5, expected));
    CHECK(!memcmp(hash, expected, sizeof(hash)));
    char text[6];
    CHECK(read(fd, text, sizeof(text)) == 5 && !memcmp(text, "abcde", 5));
    close(fd);
    scenario = NORMAL;
}

static void check_request(void)
{
    struct discovery_import file = { .filename = "chunk.pcap", .total = 16384 };
    struct discovery_progress p;
    CHECK(!discovery_import_start(&file, &p));
    json_int_t id = p.session;
    char       payload[8193], body[13000];
    memset(payload, 'A', sizeof(payload) - 1);
    payload[sizeof(payload) - 1] = 0;
    CHECK(discovery_chunk_request(NULL, 0, &p) == EINVAL);
    CHECK(discovery_chunk_request(body, DISCOVERY_CHUNK_BODY + 1, &p) ==
          EINVAL);

    // Keys in any order are valid. The input can be non-NUL-terminated.
    int n = snprintf(
        body, sizeof(body),
        "{\"data\": \"%s\", \"seq\":0, \"session\":%" JSON_INTEGER_FORMAT "}",
        payload, id);
    CHECK(n > 0 && (size_t) n < sizeof(body));
    body[n] = 'x';
    CHECK(!discovery_chunk_request(body, n, &p));
    CHECK(p.next_seq == 1 && p.received == 6144);
    CHECK(discovery_chunk_request(body, n + 1, &p) == EINVAL);
    CHECK(discovery_chunk_request(body, n - 1, &p) == EINVAL);
    body[7000] = 'B';
    CHECK(discovery_chunk_request(body, n, &p) == EEXIST);
    body[7000]       = 'A';
    const char bad[] = { 0, '\t', '\n', '\\', '"', '=', '!', (char) 0xff };
    for (size_t i = 0; i < sizeof(bad); i++) {
        body[42] = bad[i];
        CHECK(discovery_chunk_request(body, n, &p) == EINVAL);
    }

    // Large unknown fields, duplicate keys and wrong types must not
    // accidentally satisfy the three-field schema after compaction.
    const char *invalid[] = {
        "{\"session\":%lld,\"seq\":1,\"data\":\"%s\",\"data\":\"\"}",
        "{\"session\":%lld,\"seq\":1,\"%s\":1,\"data\":\"\"}",
        "{\"session\":%lld,\"seq\":1,\"other\":\"%s\"}",
        "{\"session\":%lld,\"seq\":1,\"data\":[\"%s\"]}",
        "{\"session\":%lld,\"seq\":\"%s\",\"data\":\"\"}",
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        n = snprintf(body, sizeof(body), invalid[i], (long long) id, payload);
        CHECK(discovery_chunk_request(body, n, &p) == EINVAL);
    }
    // Escaped data uses full JSON decoding and is still an identical retry.
    n = snprintf(body, sizeof(body),
                 "{\"session\":%lld,\"seq\":0,\"data\":\"\\u0041%s\"}",
                 (long long) id, payload + 1);
    CHECK(!discovery_chunk_request(body, n, &p));
    CHECK(p.next_seq == 1 && p.received == 6144);
    n = snprintf(body, sizeof(body),
                 "{\"session\":%lld,\"seq\":1,\"data\":\"%s\"}", (long long) id,
                 payload);
    CHECK(!discovery_chunk_request(body, n, &p));
    CHECK(p.next_seq == 2 && p.received == 12288);
    json_decref(discovery_sessions(id));
    wait_state(id, "cancelled", NULL);
}

int main(void)
{
    CHECK(!setenv("NEURON_DISCOVERY_STORAGE","off",1));
    struct discovery_import   file = { .filename   = "unit.pcap",
                                     .total      = 10,
                                     .request_id = "retry" };
    struct discovery_progress p;
    CHECK(!setenv(DISCOVERY_TMPDIR, "./not-a-staging-directory", 1));
    discovery_open();
    CHECK(discovery_import_start(&file, &p) == EIO);
    CHECK(!setenv(DISCOVERY_TMPDIR, ".", 1));
    check_stage();
    check_request();
    int baseline = descriptors();
    scenario     = LOW_DISK;
    CHECK(discovery_import_start(&file, &p) == ENOSPC);
    CHECK(descriptors() == baseline);
    scenario = NORMAL;
    CHECK(!discovery_import_start(&file, &p));
    json_int_t first = p.session;
    CHECK(!discovery_import_chunk(first, 0, "YWJj", 4, &p));
    CHECK(descriptors() == baseline + 1);
    // The idle supervisor must clean up with no client polling.
    usleep(500000);
    CHECK(descriptors() == baseline);
    wait_state(first, "failed", "upload_timeout");
    CHECK(!discovery_import_start(&file, &p) && p.session != first);
    CHECK(discovery_import_chunk(first, 0, "YWJj", 4, &p) == ECANCELED);
    scenario = FULL_DISK;
    CHECK(discovery_import_chunk(p.session, 0, "YWJj", 4, &p) == ENOSPC);
    wait_state(p.session, "failed", "insufficient_storage");
    CHECK(descriptors() == baseline);

    // A retry can only succeed if the entire previous range is readable.
    scenario = NORMAL;
    CHECK(!discovery_import_start(&file, &p));
    CHECK(!discovery_import_chunk(p.session, 0, "YWJj", 4, &p));
    scenario = MISSING_BYTES;
    CHECK(discovery_import_chunk(p.session, 0, "YWJj", 4, &p) == EIO);
    wait_state(p.session, "failed", "upload_write_failed");
    CHECK(descriptors() == baseline);

    // Force cancellation while a short-lived write owns the stage. Querying
    // sessions, a conflicting write and finish must not wait for disk I/O.
    scenario = SLOW_WRITE;
    CHECK(!pthread_barrier_init(&barrier, NULL, 2));
    CHECK(!discovery_import_start(&file, &p));
    json_int_t id = p.session, result;
    pthread_t  writer;
    CHECK(!pthread_create(&writer, NULL, send_chunk, &id));
    pthread_barrier_wait(&barrier);
    CHECK(discovery_import_chunk(id, 0, "YWJj", 4, &p) == EBUSY);
    CHECK(discovery_import_finish(id, &result) == EBUSY);
    json_decref(discovery_sessions(id));
    wait_state(id, "stopping", NULL);
    pthread_barrier_wait(&barrier);
    CHECK(!pthread_join(writer, NULL));
    pthread_barrier_destroy(&barrier);
    wait_state(id, "cancelled", NULL);
    CHECK(descriptors() == baseline);
    scenario = NORMAL;
    for (int i = 0; i < 10; i++) {
        CHECK(!discovery_import_start(&file, &p));
        discovery_close();
        CHECK(!discovery_ready() && descriptors() == baseline);
        discovery_open();
    }
    discovery_close();
    return 0;
}

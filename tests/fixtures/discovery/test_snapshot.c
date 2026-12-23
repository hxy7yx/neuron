// Exercise the live publication boundary without opening a network interface.
#define _GNU_SOURCE
#include "budget.h"
#include "result_io.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define CHECK(expression)                                                    \
    do {                                                                     \
        if (!(expression)) {                                                 \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expression); \
            return 1;                                                        \
        }                                                                    \
    } while (0)

static int register_slots(void)
{
    static struct discovery_registers table;
    int fd       = memfd_create("registers", MFD_CLOEXEC);
    int slot     = memfd_create("inventory", MFD_CLOEXEC);
    int final_fd = memfd_create("sealed", MFD_CLOEXEC);
    CHECK(fd >= 0 && slot >= 0 && final_fd >= 0);
    struct discovery_publisher state = { .registers_fd = fd,
                                         .registers    = &table };
    struct discovery_update    update;
    json_t *doc        = json_pack("{s:[],s:[]}", "devices", "hosts");
    table.header.count = 1;
    table.rows[0]      = (struct discovery_register) { .samples     = 1,
                                                  .response_id = 1,
                                                  .connection  = 1,
                                                  .count       = 1,
                                                  .area = REGISTER_HOLDING,
                                                  .raw  = 7,
                                                  .max  = 9 };
    CHECK(discovery_send_snapshot(slot, doc, &state));
    table.rows[0].raw = 9;
    CHECK(!discovery_send_snapshot(slot, doc, &state));
    // The worker can finish before the last preview has been consumed.
    CHECK(discovery_write_registers(final_fd, true, &table));
    char *body = discovery_read_result(slot, fd, &update);
    CHECK(body && update.registers && update.registers->rows[0].raw == 7 &&
          !update.registers->header.partial);
    free(body);
    free(update.registers);
    struct discovery_registers *sealed = discovery_read_registers(final_fd);
    CHECK(sealed && sealed->rows[0].raw == 9 && sealed->header.partial);
    free(sealed);
    close(final_fd);
    // Leave an older valid table in place and fail a new write.
    state.registers_fd = -1;
    CHECK(discovery_send_snapshot(slot, doc, &state));
    body = discovery_read_result(slot, fd, &update);
    CHECK(body && update.delta && !update.registers);
    free(body);
    free(update.delta);
    state.registers_fd = fd;
    CHECK(discovery_send_snapshot(slot, doc, &state));
    body = discovery_read_result(slot, fd, &update);
    CHECK(body && update.delta && update.registers &&
          update.registers->rows[0].raw == 9);
    free(body);
    free(update.delta);
    free(update.registers);
    // Short, malformed and duplicate records cannot be exposed.
    CHECK(!ftruncate(fd, sizeof(table.header) + 1));
    CHECK(!discovery_read_registers(fd));
    table.rows[0].area = REGISTER_COIL;
    CHECK(discovery_write_registers(fd, false, &table));
    CHECK(!discovery_read_registers(fd));
    table.rows[0].area   = REGISTER_HOLDING;
    table.header.samples = 1;
    table.history[0] =
        (struct discovery_sample) { .index = 1, .response_id = 1 };
    CHECK(discovery_write_registers(fd, false, &table));
    CHECK(!discovery_read_registers(fd));
    table.history[0].index = 0;
    CHECK(discovery_write_registers(fd, false, &table));
    CHECK(!ftruncate(fd, sizeof(table.header) + sizeof(table.rows[0]) + 1));
    CHECK(!discovery_read_registers(fd));
    table.header.samples = DISCOVERY_SAMPLE_MAX + 1;
    CHECK(!discovery_write_registers(fd, false, &table));
    CHECK(pwrite(fd, &table.header.samples, sizeof(uint32_t),
                 offsetof(struct discovery_register_header, samples)) ==
          sizeof(uint32_t));
    CHECK(!discovery_read_registers(fd));
    table.header.samples = 0;
    table.header.count   = 2;
    table.rows[1]        = table.rows[0];
    CHECK(discovery_write_registers(fd, false, &table));
    CHECK(!discovery_read_registers(fd));
    table.header.count = UINT32_MAX;
    CHECK(!discovery_write_registers(fd, false, &table));
    CHECK(pwrite(fd, &table.header.count, sizeof(uint32_t),
                 offsetof(struct discovery_register_header, count)) ==
          sizeof(uint32_t));
    CHECK(!discovery_read_registers(fd));
    json_decref(doc);
    json_decref(state.previous);
    close(slot);
    close(fd);
    return 0;
}

int main(void)
{
    CHECK(!register_slots());
    CHECK(discovery_cpu_seconds(0) == 5 && discovery_cpu_seconds(60) == 5);
    CHECK(discovery_cpu_seconds(DISCOVERY_DEFAULT_SECONDS) == 1445);
    CHECK(discovery_cpu_seconds(DISCOVERY_MAX_SECONDS) == 30245);
    struct discovery_budget budget = discovery_budget_start(0);
    // Simulate one sample per second for an entire shift, including a
    // subsequent idle period. CPU time in microseconds exceeds 32 bits.
    for (int64_t i = 1; i <= DISCOVERY_MAX_SECONDS; ++i)
        CHECK(discovery_budget_charge(&budget, i * 1000, i * 50000));
    int64_t end = budget.last_ms + 300000;
    CHECK(discovery_budget_charge(&budget, end, budget.cpu_us));
    CHECK(
        !discovery_budget_charge(&budget, end + 6000, budget.cpu_us + 6000000));
    struct discovery_update update;
    int                     slot = memfd_create("test-preview", MFD_CLOEXEC);
    int                     out  = memfd_create("test-final", MFD_CLOEXEC);
    CHECK(slot >= 0 && out >= 0);
    json_t *doc = json_pack("{s:i}", "n", 1);
    CHECK(doc);
    CHECK(!discovery_read_result(slot, -1, &update));

    // A slow reader cannot be overtaken by the next publication.
    CHECK(discovery_send_snapshot(slot, doc, NULL));
    CHECK(!json_integer_set(json_object_get(doc, "n"), 2));
    CHECK(!discovery_send_snapshot(slot, doc, NULL));
    char *first = discovery_read_result(slot, -1, &update);
    CHECK(first && !strcmp(first, "{\"n\":1}"));
    CHECK(!discovery_read_result(slot, -1, &update));
    CHECK(discovery_send_snapshot(slot, doc, NULL));
    char *second = discovery_read_result(slot, -1, &update);
    CHECK(second && !strcmp(second, "{\"n\":2}"));
    CHECK(!strcmp(first, "{\"n\":1}"));
    free(first);
    free(second);

    // A worker may be killed even after writing the closing brace. Until
    // commit the reader must ignore the bytes without truncating the slot.
    CHECK(pwrite(slot, "{}", 2, 1) == 2);
    CHECK(!discovery_read_result(slot, -1, &update));
    CHECK(lseek(slot, 0, SEEK_END) == 3);
    CHECK(!discovery_send_snapshot(slot, doc, NULL));
    CHECK(pwrite(out, "{\"n\":3}", 7, 0) == 7);
    char *final = discovery_read_result(out, -1, NULL);
    CHECK(final && !strcmp(final, "{\"n\":3}"));
    free(final);

    // Reject broken committed envelopes and free the slot for the next one.
    CHECK(pwrite(slot, "\1{\0}", 4, 0) == 4);
    CHECK(!discovery_read_result(slot, -1, &update));
    CHECK(pwrite(slot, "\1{", 2, 0) == 2);
    CHECK(!discovery_read_result(slot, -1, &update));
    CHECK(pwrite(slot, "\1{}", 3, 0) == 3);
    CHECK(!ftruncate(slot, DISCOVERY_BODY_MAX + 2));
    CHECK(!discovery_read_result(slot, -1, &update));
    CHECK(lseek(slot, 0, SEEK_END) == 0);

    // Exercise the maximum JSON size and the byte immediately above it.
    char *text = malloc(DISCOVERY_BODY_MAX);
    CHECK(text);
    memset(text, 'x', DISCOVERY_BODY_MAX);
    size_t length = DISCOVERY_BODY_MAX - strlen("{\"n\":\"\"}");
    CHECK(!json_object_set_new(doc, "n", json_stringn(text, length + 1)));
    CHECK(!discovery_send_snapshot(slot, doc, NULL));
    CHECK(!json_object_set_new(doc, "n", json_stringn(text, length)));
    CHECK(discovery_send_snapshot(slot, doc, NULL));
    char *large = discovery_read_result(slot, -1, &update);
    CHECK(large && strlen(large) == DISCOVERY_BODY_MAX);
    free(large);
    free(text);
    json_decref(doc);

    struct discovery_publisher state = { 0 };
    CHECK(discovery_send_snapshot(slot, NULL, &state));
    CHECK(!discovery_read_result(slot, -1, &update) && update.heartbeat &&
          !update.delta);
    CHECK(!state.revision && !state.previous);
    json_t *a = json_loads(
        "{\"devices\":[{\"port\":1}],\"hosts\":[{\"ip\":\"a\"}]}", 0, NULL);
    json_t *b = json_loads("{\"devices\":[{\"port\":1},{\"port\":2}],\"hosts\":"
                           "[{\"ip\":\"a\"},{\"ip\":\"b\"}]}",
                           0, NULL);
    CHECK(a && b && discovery_send_snapshot(slot, a, &state));
    CHECK(!discovery_send_snapshot(slot, b, &state));
    CHECK(state.revision == 1 && state.previous == a);
    first = discovery_read_result(slot, -1, &update);
    CHECK(first && !update.delta && !update.heartbeat);
    free(first);
    CHECK(discovery_send_snapshot(slot, b, &state));
    second = discovery_read_result(slot, -1, &update);
    CHECK(second && update.delta && update.base == 1 &&
          !strcmp(update.delta,
                  "{\"devices\":[{\"port\":2}],\"hosts\":[{\"ip\":\"b\"}]}"));
    free(second);
    free(update.delta);
    // A large change or invalid declared length must never expand the slot.
    char *big = malloc(DISCOVERY_DELTA_MAX);
    CHECK(big);
    memset(big, 'x', DISCOVERY_DELTA_MAX);
    json_t *c = json_deep_copy(b);
    CHECK(c &&
          !json_object_set_new(c, "extra",
                               json_stringn(big, DISCOVERY_DELTA_MAX)));
    free(big);
    CHECK(discovery_send_snapshot(slot, c, &state));
    second = discovery_read_result(slot, -1, &update);
    CHECK(second && !update.delta && strlen(second) > DISCOVERY_DELTA_MAX);
    free(second);
    json_decref(a);
    json_decref(b);
    json_decref(c);
    json_decref(state.previous);
    char                    marker = WITH_DELTA;
    struct discovery_header broken = { 1, UINT32_MAX };
    CHECK(pwrite(slot, &broken, sizeof(broken), 1) == sizeof(broken));
    CHECK(pwrite(slot, &marker, 1, 0) == 1);
    CHECK(!discovery_read_result(slot, -1, &update) && !update.delta);
    CHECK(lseek(slot, 0, SEEK_END) == 0);
    close(out);
    close(slot);
    return 0;
}

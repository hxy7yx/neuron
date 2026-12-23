// Test-only registry and deterministic live source. No network access.
#include "capture.h"
#include "protocol.h"
#include "register_store.h"
#include <string.h>
#include <time.h>

struct sample {
    bool    pending;
    uint8_t id;
    int64_t at;
};

static enum discovery_probe probe(const uint8_t *p, size_t n, bool midstream)
{
    (void) midstream;
    if (p[0] != 'Q')
        return PROBE_REJECT;
    if (n < 6)
        return PROBE_MORE;
    return !memcmp(p, "Q-TEST", 6) ? PROBE_MATCH : PROBE_REJECT;
}

static size_t frame_size(const uint8_t *p, size_t n, bool response)
{
    if (n >= 6 && memcmp(p, response ? "R-TEST" : "Q-TEST", 6))
        return 0;
    return 8;
}

static enum discovery_message decode(void *state, bool response,
                                     const uint8_t *p, size_t n, int64_t at,
                                     struct discovery_counts *counts,
                                     struct discovery_event * event)
{
    (void) n;
    struct sample *request = state;
    if (!response) {
        *request = (struct sample) { true, p[6], at };
        return MESSAGE_REQUEST;
    }
    if (!request->pending || request->id != p[6]) {
        counts->invalid++;
        return MESSAGE_IGNORE;
    }
    request->pending = false;
    *event           = (struct discovery_event) { .area        = "sample",
                                        .unit        = p[6],
                                        .start       = p[7],
                                        .count       = 1,
                                        .request_at  = request->at,
                                        .response_at = at };
    return MESSAGE_REPLY;
}

static void finish(void *state, struct discovery_counts *counts)
{
    const struct sample *request = state;
    if (request->pending)
        counts->unanswered++;
}

static const struct discovery_adapter sample = { .state_size =
                                                     sizeof(struct sample),
                                                 .probe      = probe,
                                                 .frame_size = frame_size,
                                                 .decode     = decode,
                                                 .finish     = finish };

#define REGISTER(symbol, label) { label, &symbol },
const struct discovery_protocol discovery_protocols[] = {
    DISCOVERY_PROTOCOLS(REGISTER) { "test-only", &sample },
};
#undef REGISTER
const size_t discovery_protocol_count =
    sizeof(discovery_protocols) / sizeof(discovery_protocols[0]);

// Repeat an identical capture through the live loop, including the original
// timestamps. Signal stop on the last packet and supply a known drop count.
static volatile sig_atomic_t stopped;
static bool                  live;
static int                   frames, snapshots, idle_ticks;
static bool                  invalid_snapshot;
static int                   accelerated;
static bool                  drop;

// Advance the live clock one preview interval per input frame. This forces
// publication between the two halves of a header and of an open transaction.
int __real_clock_gettime(clockid_t, struct timespec *);
int __wrap_clock_gettime(clockid_t clock, struct timespec *ts)
{
    if (!live || clock != CLOCK_MONOTONIC)
        return __real_clock_gettime(clock, ts);
    // Place the simulated system uptime beyond the 32-bit millisecond range.
    int64_t ms = 3000000000LL +
        (int64_t)(frames + idle_ticks) *
            (accelerated ? 60000 : DISCOVERY_SNAPSHOT_MS);
    ts->tv_sec  = ms / 1000;
    ts->tv_nsec = (ms % 1000) * 1000000L;
    return 0;
}

static bool preview(const json_t *doc)
{
    if (!doc)
        return true;
    json_t *    diag   = json_object_get(doc, "diagnostics");
    const char *source = json_string_value(json_object_get(doc, "source"));
    ++snapshots;
    if (!source || strcmp(source, "live") ||
        json_integer_value(json_object_get(diag, "frames")) != frames ||
        json_integer_value(json_object_get(diag, "unanswered_reads")) ||
        json_integer_value(json_object_get(diag, "incomplete_streams")) ||
        !json_is_array(json_object_get(doc, "hosts")) ||
        !json_is_integer(json_object_get(diag, "dropped")))
        invalid_snapshot = true;
    return true;
}

int __real_pcap_next_ex(pcap_t *, struct pcap_pkthdr **, const u_char **);
int __wrap_pcap_next_ex(pcap_t *pc, struct pcap_pkthdr **h, const u_char **p)
{
    if (accelerated) {
        static struct pcap_pkthdr header   = { .caplen = 14, .len = 14 };
        static const uint8_t      data[14] = { 0 };
        if (++frames > accelerated / 60)
            return PCAP_ERROR;
        header.ts.tv_sec = frames * 60;
        *h               = &header;
        *p               = data;
        return 1;
    }
    // Two idle periods produce one empty preview, then no duplicate.
    if (live && idle_ticks < 2) {
        idle_ticks++;
        return 0;
    }
    int rc = __real_pcap_next_ex(pc, h, p);
    if (live && rc == 1)
        ++frames;
    if (live && rc == PCAP_ERROR_BREAK) {
        stopped = 1;
        return 0;
    }
    return rc;
}

int __wrap_pcap_stats(pcap_t *pc, struct pcap_stat *stats)
{
    (void) pc;
    *stats = (struct pcap_stat) { .ps_drop = drop && frames >= 2 };
    return 0;
}

static json_t *collect(const char *path, bool online,
                       struct register_store *store)
{
    char    error[PCAP_ERRBUF_SIZE];
    pcap_t *pc = pcap_open_offline(path, error);
    if (!pc)
        return NULL;
    live        = online;
    json_t *doc = NULL;
    int     rc  = discovery_collect(pc, DISCOVERY_INVENTORY,
                               online ? DISCOVERY_MAX_SECONDS : 0, &stopped,
                               preview, store, &doc);
    pcap_close(pc);
    const char *source = json_string_value(json_object_get(doc, "source"));
    if ((rc != 0 && rc != WORKER_LOSS) || !source ||
        strcmp(source, online ? "live" : "file")) {
        json_decref(doc);
        return NULL;
    }
    return doc;
}

// Advance one minute per inert frame. The deadline alone should stop the
// loop at exactly the requested duration, without EOF or a stop signal.
static int deadlines(void)
{
    pcap_t *pc = pcap_open_dead(DLT_EN10MB, 65535);
    if (!pc)
        return 1;
    live            = true;
    int durations[] = { DISCOVERY_DEFAULT_SECONDS, DISCOVERY_MAX_SECONDS };
    for (size_t i = 0; i < 2; ++i) {
        accelerated = durations[i];
        frames = snapshots = 0;
        json_t *doc        = NULL;
        int     status = discovery_collect(pc, DISCOVERY_INVENTORY, accelerated,
                                       NULL, preview, NULL, &doc);
        json_decref(doc);
        if (status || invalid_snapshot || frames != accelerated / 60 ||
            snapshots != frames - 1) {
            pcap_close(pc);
            return 1;
        }
    }
    pcap_close(pc);
    return 0;
}

int main(int argc, char **argv)
{
    static struct register_store imported, captured;
    if (argc == 3 && !strcmp(argv[1], "--drop")) {
        drop        = true;
        json_t *doc = collect(argv[2], true, &captured);
        const struct discovery_registers *table = &captured.snapshot;
        bool ok = doc && json_is_true(json_object_get(doc, "partial")) &&
            table->header.samples == 9 && table->rows[0].steps == 1 &&
            table->history[3].kind == SAMPLE_GAP &&
            table->history[6].kind == SAMPLE_STEP;
        json_decref(doc);
        return ok ? 0 : 1;
    }
    if (argc != 2)
        return 1;
    if (!strcmp(argv[1], "--deadlines"))
        return deadlines();
    json_t *file   = collect(argv[1], false, &imported);
    json_t *online = collect(argv[1], true, &captured);
    json_t *diag   = json_object_get(online, "diagnostics");
    int     ok     = stopped && snapshots == frames + 1 && frames > 0 &&
        !invalid_snapshot && !json_object_del(online, "source") &&
        !json_object_del(file, "source") && !json_object_del(diag, "dropped") &&
        json_equal(file, online) &&
        !memcmp(&imported.snapshot, &captured.snapshot,
                sizeof(imported.snapshot)) &&
        !json_dumpf(online, stdout, JSON_COMPACT);
    json_decref(file);
    json_decref(online);
    return ok ? 0 : 1;
}

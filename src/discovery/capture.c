#include "capture.h"
#include <errno.h>
#include <poll.h>
#include <time.h>

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

// Aim to spend about 2% or less of the observation window on previews.
// An expensive render must not trigger a burst of overdue timer events.
static int64_t next_snapshot(int64_t begin)
{
    int64_t end   = now_ms();
    int64_t delay = (end - begin) * 50;
    if (delay < DISCOVERY_SNAPSHOT_MS)
        delay = DISCOVERY_SNAPSHOT_MS;
    if (delay > DISCOVERY_SNAPSHOT_MAX_MS)
        delay = DISCOVERY_SNAPSHOT_MAX_MS;
    return end + delay;
}

static int source_info(pcap_t *pc, bool live, json_t *doc,
                       struct discovery_engine *engine,
                       json_int_t *             last_dropped)
{
    if (json_object_set_new(doc, "source", json_string(live ? "live" : "file")))
        return -1;
    if (!live)
        return 0;
    struct pcap_stat stats   = { 0 };
    bool             known   = !pcap_stats(pc, &stats);
    json_int_t       dropped = (json_int_t) stats.ps_drop + stats.ps_ifdrop;
    // Counters are sampled at preview time. There is no packet timestamp
    // for a kernel drop. Break continuity once at the detection boundary.
    if (known && engine && dropped != *last_dropped) {
        discovery_capture_loss(engine);
        *last_dropped = dropped;
    }
    if (json_object_set_new(json_object_get(doc, "diagnostics"), "dropped",
                            known ? json_integer(dropped) : json_null()))
        return -1;
    if (!known || stats.ps_drop || stats.ps_ifdrop)
        return json_object_set_new(doc, "partial", json_true());
    return 0;
}

static int read_capture(pcap_t *pc, struct discovery_engine *r, int seconds,
                        const volatile sig_atomic_t *stop,
                        discovery_publish_fn publish, json_t **out)
{
    bool          live  = seconds != 0;
    bool          dirty = true; // Publish an empty view for an idle link.
    bool          source_error = false;
    json_int_t    last_dropped = 0;
    int64_t       start        = now_ms();
    int64_t       deadline     = start + (int64_t) seconds * 1000;
    int64_t       next         = start + DISCOVERY_SNAPSHOT_MS;
    int64_t       pulse        = start + DISCOVERY_HEARTBEAT_MS;
    struct pollfd fd           = { .fd     = live ? pcap_get_selectable_fd(pc) : -1,
                         .events = POLLIN };
    if (pcap_datalink(pc) != DLT_EN10MB)
        return WORKER_FORMAT;
    while (!stop || !*stop) {
        if (live) {
            int64_t now = now_ms();
            if (now >= deadline)
                break;
            // Check the timer even when the interface is idle or saturated.
            // A failed preview must not discard pending frames or end a job.
            if (publish && dirty && now >= next) {
                json_t *snapshot = discovery_snapshot(r);
                if (snapshot &&
                    !source_info(pc, true, snapshot, r, &last_dropped) &&
                    publish(snapshot)) {
                    dirty = false;
                    pulse = now + DISCOVERY_HEARTBEAT_MS;
                }
                json_decref(snapshot);
                next = next_snapshot(now);
                continue;
            }
            if (seconds > DISCOVERY_SHORT_SECONDS && publish && now >= pulse) {
                publish(NULL);
                pulse = now + DISCOVERY_HEARTBEAT_MS;
            }
        }
        struct pcap_pkthdr *header;
        const uint8_t *     data;
        int                 rc = pcap_next_ex(pc, &header, &data);
        if (rc == PCAP_ERROR_BREAK && !live)
            break;
        if (rc < 0) {
            source_error = true;
            break;
        }
        if (!rc && live) {
            if ((poll(&fd, 1, 50) < 0 && errno != EINTR) ||
                (fd.revents & (POLLERR | POLLNVAL | POLLHUP))) {
                source_error = true;
                break;
            }
            continue;
        }
        if (rc == 1) {
            if (discovery_feed(r, header, data))
                return WORKER_INPUT;
            dirty = true;
        }
    }

    return discovery_finish(r, source_error, out) ? WORKER_INPUT : 0;
}

int discovery_collect(pcap_t *pc, enum discovery_output output, int seconds,
                      const volatile sig_atomic_t *stop,
                      discovery_publish_fn         publish,
                      struct register_store *store, json_t **out)
{
    *out                       = NULL;
    struct discovery_engine *r = discovery_new(output, store);
    if (!r)
        return WORKER_OUTPUT;
    json_t *doc    = NULL;
    int     status = read_capture(pc, r, seconds, stop, publish, &doc);
    discovery_free(r);
    if (status)
        return status;
    if (output != DISCOVERY_READS &&
        source_info(pc, seconds != 0, doc, NULL, NULL)) {
        json_decref(doc);
        return WORKER_OUTPUT;
    }
    *out = doc;
    return json_is_true(json_object_get(doc, "partial")) ? WORKER_LOSS : 0;
}

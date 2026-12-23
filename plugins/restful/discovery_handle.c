#include "discovery_handle.h"
#include "define.h"
#include "discovery/history.h"
#include "discovery/interfaces.h"
#include "discovery/modbus_routes.h"
#include "discovery/protocol/catalog.h"
#include "discovery/storage.h"
#include "utils/http.h"
#include "utils/neu_jwt.h"
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool authorized(nng_aio *aio)
{
    // With --disable_auth the caller's role is enforced by the upstream
    // management service, as for the other Neuron management routes.
    if (discovery_ready() &&
        (disable_jwt ||
         neu_jwt_discovery_admin(neu_http_get_header(aio, "Authorization"))))
        return true;
    neu_http_unauthorized(aio, "{\"error\":\"local_admin_required\"}");
    return false;
}

static void reply(nng_aio *aio, json_t *doc)
{
    char *body = doc ? json_dumps(doc, JSON_COMPACT) : NULL;
    json_decref(doc);
    if (!body) {
        neu_http_internal_error(aio, "{\"error\":\"no_memory\"}");
        return;
    }
    neu_http_ok(aio, body);
    free(body);
}

static json_t *request(nng_aio *aio, size_t max)
{
    void * data = NULL;
    size_t n    = 0;
    nng_http_req_get_data(nng_aio_get_input(aio, 0), &data, &n);
    if (!data || !n || n > max)
        return NULL;
    return json_loadb(data, n, JSON_REJECT_DUPLICATES, NULL);
}

static json_int_t number(nng_aio *aio, const char *key)
{
    json_t *   obj   = request(aio, 4096);
    json_int_t value = json_object_size(obj) == 1
        ? json_integer_value(json_object_get(obj, key))
        : 0;
    json_decref(obj);
    return value;
}

void handle_discovery_capabilities(nng_aio *aio)
{
    if (!authorized(aio))
        return;
    const char *iface = getenv(DISCOVERY_INTERFACE);
    char        chosen[IF_NAMESIZE];
    json_t *    choices = NULL;
    if (discovery_auto_interfaces()) {
        choices = discovery_interfaces();
        if (discovery_select_interface(choices, NULL, chosen))
            iface = chosen;
    }
#define NAME(symbol, label) label,
    static const char *const names[] = { DISCOVERY_PROTOCOLS(NAME) };
#undef NAME
    json_t *doc =
        json_pack("{s:s?,s:i,s:i,s:i,s:i,s:i,s:i,s:i,s:i,s:i,s:b,s:s,s:[]}",
                  "interface", iface, "max_seconds", DISCOVERY_MAX_SECONDS,
                  "max_import_bytes", DISCOVERY_IMPORT_MAX, "max_file_bytes",
                  DISCOVERY_FILE_MAX, "max_chunk_bytes", DISCOVERY_CHUNK_MAX,
                  "upload_idle_ms", DISCOVERY_UPLOAD_IDLE_MS,
                  "upload_lifetime_ms", DISCOVERY_UPLOAD_LIFETIME_MS,
                  "max_jobs", 1, "snapshot_interval_ms", DISCOVERY_SNAPSHOT_MS,
                  "snapshot_max_interval_ms", DISCOVERY_SNAPSHOT_MAX_MS,
                  "active_probe", 0, "protocol", names[0], "protocols");
    if (choices) {
        json_t *hints = discovery_modbus_routes();
        if (hints) {
            for (size_t i = json_array_size(hints); i > 0; --i)
                if (!discovery_select_interface(
                        choices, json_array_get(hints, i - 1), chosen))
                    json_array_remove(hints, i - 1);
            json_object_set_new(doc, "modbus_interfaces", hints);
        }
        if (json_object_set_new(doc, "interfaces", choices)) {
            json_decref(doc);
            doc = NULL;
        }
    }
    for (size_t i = 0; doc && i < sizeof(names) / sizeof(names[0]); ++i) {
        if (json_array_append_new(json_object_get(doc, "protocols"),
                                  json_string(names[i]))) {
            json_decref(doc);
            doc = NULL;
        }
    }
    if (doc &&
        (json_object_set_new(doc, "default_seconds",
                             json_integer(DISCOVERY_DEFAULT_SECONDS)) ||
         json_object_set_new(doc, "delta_history",
                             json_integer(DISCOVERY_DELTA_HISTORY)) ||
         json_object_set_new(doc, "max_delta_bytes",
                             json_integer(DISCOVERY_DELTA_MAX)) ||
         json_object_set_new(doc, "max_registers",
                             json_integer(DISCOVERY_REGISTER_MAX)) ||
         json_object_set_new(doc, "max_register_page",
                             json_integer(DISCOVERY_REGISTER_PAGE)) ||
         json_object_set_new(doc, "history_persistence",
                             json_boolean(discovery_storage_ready())) ||
         json_object_set_new(doc, "max_archive_samples",
                             json_integer(DISCOVERY_ARCHIVE_SAMPLES)) ||
         json_object_set_new(doc, "checkpoint_interval_ms",
                             json_integer(DISCOVERY_SAVE_MS)) ||
         json_object_set_new(doc, "retention_seconds",
                             json_integer(DISCOVERY_RETENTION_S)) ||
         json_object_set_new(doc, "max_history_samples",
                             json_integer(DISCOVERY_SAMPLE_MAX)) ||
         json_object_set_new(doc, "match_same_point", json_true()) ||
         json_object_set_new(doc, "max_match_readings",
                             json_integer(DISCOVERY_MATCH_MAX)) ||
         json_object_set_new(doc, "max_match_candidates",
                             json_integer(DISCOVERY_MATCH_MAX)) ||
         json_object_set_new(doc, "max_match_window_ms",
                             json_integer(DISCOVERY_WINDOW_MAX)) ||
         json_object_set_new(doc, "max_match_scales",
                             json_integer(DISCOVERY_SCALE_MAX)) ||
         json_object_set_new(doc, "long_job_stall_ms",
                             json_integer(DISCOVERY_STALL_MS)) ||
         json_object_set_new(doc, "long_job_cpu_percent",
                             json_integer(DISCOVERY_CPU_PERCENT)))) {
        json_decref(doc);
        doc = NULL;
    }
    reply(aio, doc);
}

static void start(nng_aio *aio, int seconds, const char *iface,
                  const void *data, size_t size)
{
    json_int_t id;
    switch (discovery_start(seconds, iface, data, size, &id)) {
    case 0:
        reply(aio, json_pack("{s:I}", "session", id));
        break;
    case EBUSY:
        neu_http_conflict(aio, "{\"error\":\"discovery_busy\"}");
        break;
    case EINVAL:
        neu_http_bad_request(aio, "{\"error\":\"invalid_input\"}");
        break;
    default:
        neu_http_internal_error(aio, "{\"error\":\"cannot_start\"}");
    }
}

void handle_discovery_start(nng_aio *aio)
{
    if (!authorized(aio))
        return;
    json_t *   doc      = request(aio, 4096);
    json_int_t duration = 0;
    if (json_is_object(doc) && !json_object_size(doc))
        duration = DISCOVERY_DEFAULT_SECONDS;
    else if (json_object_size(doc) == 1)
        duration = json_integer_value(json_object_get(doc, "duration"));
    const char *iface = getenv(DISCOVERY_INTERFACE);
    char        chosen[IF_NAMESIZE];
    if (discovery_auto_interfaces()) {
        const json_t *selected = json_object_get(doc, "interface");
        json_t *      choices  = discovery_interfaces();
        if (selected && json_object_size(doc) == 2)
            duration = json_integer_value(json_object_get(doc, "duration"));
        if (discovery_select_interface(choices, selected, chosen))
            iface = chosen;
        json_decref(choices);
    }
    json_decref(doc);
    if (duration < 1 || duration > DISCOVERY_MAX_SECONDS || !iface || !*iface) {
        neu_http_bad_request(
            aio, "{\"error\":\"invalid_duration_or_interface_disabled\"}");
        return;
    }
    start(aio, (int) duration, iface, NULL, 0);
}

void handle_discovery_import(nng_aio *aio)
{
    if (!authorized(aio))
        return;
    void * data = NULL;
    size_t n    = 0;
    nng_http_req_get_data(nng_aio_get_input(aio, 0), &data, &n);
    start(aio, 0, NULL, data, n);
}

static void import_error(nng_aio *aio, int rc)
{
    switch (rc) {
    case EINVAL:
        neu_http_bad_request(aio, "{\"error\":\"invalid_upload\"}");
        break;
    case EBUSY:
        neu_http_conflict(aio, "{\"error\":\"discovery_busy\"}");
        break;
    case EEXIST:
        neu_http_conflict(aio, "{\"error\":\"upload_conflict\"}");
        break;
    case ENODATA:
        neu_http_conflict(aio, "{\"error\":\"incomplete_upload\"}");
        break;
    case ECANCELED:
        neu_http_conflict(aio, "{\"error\":\"upload_closed\"}");
        break;
    case ENOENT:
        neu_http_not_found(aio, "{\"error\":\"unknown_session\"}");
        break;
    case ENOSPC:
    case EFBIG:
        neu_http_conflict(aio, "{\"error\":\"insufficient_storage\"}");
        break;
    default:
        neu_http_internal_error(aio, "{\"error\":\"upload_unavailable\"}");
    }
}

static void import_progress(nng_aio *aio, const struct discovery_progress *p)
{
    reply(aio,
          json_pack("{s:I,s:I,s:I,s:i}", "session", p->session, "next_seq",
                    (json_int_t) p->next_seq, "received_bytes",
                    (json_int_t) p->received, "max_chunk_bytes",
                    DISCOVERY_CHUNK_MAX));
}

static bool valid_label(const char *text, size_t capacity)
{
    if (strlen(text) >= capacity)
        return false;
    for (; *text; ++text)
        if ((unsigned char) *text < 32 || *text == 127)
            return false;
    return true;
}

void handle_discovery_import_start(nng_aio *aio)
{
    if (!authorized(aio))
        return;
    struct discovery_import   file = { 0 };
    struct discovery_progress progress;
    const char *              name, *network = "", *key = "";
    json_int_t                total;
    json_t *                  doc = request(aio, 4096);
    int                       rc  = EINVAL;
    if (doc &&
        !json_unpack_ex(doc, NULL, JSON_STRICT, "{s:s,s:I,s?:s,s?:s}",
                        "filename", &name, "total_bytes", &total, "network",
                        &network, "request_id", &key) &&
        total > 0 && total <= DISCOVERY_FILE_MAX &&
        valid_label(name, sizeof(file.filename)) && !strpbrk(name, "/\\") &&
        strcmp(name, ".") && strcmp(name, "..") &&
        valid_label(network, sizeof(file.network)) &&
        valid_label(key, sizeof(file.request_id))) {
        file.total = (size_t) total;
        strcpy(file.filename, name);
        strcpy(file.network, network);
        strcpy(file.request_id, key);
        rc = discovery_import_start(&file, &progress);
    }
    json_decref(doc);
    if (rc)
        import_error(aio, rc);
    else
        import_progress(aio, &progress);
}

void handle_discovery_import_chunk(nng_aio *aio)
{
    // Only one large JSON decode and write can be in flight. NNG has already
    // bounded the wire body before calling this handler.
    static pthread_mutex_t decoding = PTHREAD_MUTEX_INITIALIZER;
    if (!authorized(aio))
        return;
    if (pthread_mutex_trylock(&decoding)) {
        import_error(aio, EBUSY);
        return;
    }
    struct discovery_progress progress;
    void *                    data = NULL;
    size_t                    size = 0;
    nng_http_req_get_data(nng_aio_get_input(aio, 0), &data, &size);
    int rc = discovery_chunk_request(data, size, &progress);
    pthread_mutex_unlock(&decoding);
    if (rc == ERANGE) {
        char body[96];
        snprintf(body, sizeof(body),
                 "{\"error\":\"unexpected_seq\",\"next_seq\":%zu}",
                 progress.next_seq);
        neu_http_conflict(aio, body);
    } else if (rc)
        import_error(aio, rc);
    else
        import_progress(aio, &progress);
}

void handle_discovery_import_finish(nng_aio *aio)
{
    if (!authorized(aio))
        return;
    json_int_t id = number(aio, "session"), result;
    int        rc = id > 0 ? discovery_import_finish(id, &result) : EINVAL;
    if (rc)
        import_error(aio, rc);
    else
        reply(
            aio,
            json_pack("{s:I,s:b}", "session", result, "reused", result != id));
}

void handle_discovery_sessions(nng_aio *aio)
{
    if (authorized(aio))
        reply(aio, discovery_sessions(0));
}

void handle_discovery_stop(nng_aio *aio)
{
    if (!authorized(aio))
        return;
    json_int_t id = number(aio, "session");
    if (id <= 0) {
        neu_http_bad_request(aio, "{\"error\":\"invalid_session\"}");
        return;
    }
    json_t *doc = discovery_sessions(id);
    if (doc && !json_array_size(json_object_get(doc, "sessions"))) {
        json_decref(doc);
        neu_http_not_found(aio, "{\"error\":\"unknown_session\"}");
        return;
    }
    reply(aio, doc);
}

void handle_discovery_devices(nng_aio *aio)
{
    if (!authorized(aio))
        return;
    json_t *   doc    = request(aio, 4096);
    json_t *   cursor = json_object_get(doc, "after_revision");
    json_int_t id     = json_integer_value(json_object_get(doc, "session"));
    json_int_t after  = cursor ? json_integer_value(cursor) : -1;
    bool       valid  = id > 0 && json_object_size(doc) == (cursor ? 2u : 1u) &&
        (!cursor || (json_is_integer(cursor) && after >= 0));
    json_decref(doc);
    if (!valid) {
        neu_http_bad_request(aio, "{\"error\":\"invalid_session\"}");
        return;
    }
    int   rc;
    char *body = discovery_devices(id, after, &rc);
    if (body) {
        neu_http_ok(aio, body);
        free(body);
    } else if (rc == ENOENT)
        neu_http_not_found(aio, "{\"error\":\"unknown_session\"}");
    else if (rc == EBUSY)
        neu_http_conflict(aio, "{\"error\":\"no_result\"}");
    else if (rc == ERANGE)
        neu_http_conflict(aio, "{\"error\":\"future_revision\"}");
    else if (rc == EINVAL)
        neu_http_bad_request(aio, "{\"error\":\"live_session_required\"}");
    else
        neu_http_internal_error(aio, "{\"error\":\"no_memory\"}");
}

static void query_points(nng_aio *aio, enum discovery_view view)
{
    if (!authorized(aio))
        return;
    // Bound the cost of candidate search through JSON serialization.
    // No capture, collection or other discovery request waits for this lock.
    static pthread_mutex_t matching = PTHREAD_MUTEX_INITIALIZER;
    if (view == DISCOVERY_MATCH && pthread_mutex_trylock(&matching)) {
        neu_http_conflict(aio, "{\"error\":\"match_busy\"}");
        return;
    }
    int     rc;
    json_t *doc =
        request(aio, view == DISCOVERY_MATCH ? DISCOVERY_MATCH_BODY : 4096);
    json_t *result = discovery_query_points(view, doc, &rc);
    json_decref(doc);
    if (result)
        reply(aio, result);
    else if (rc == EINVAL)
        neu_http_bad_request(aio,
                             view == DISCOVERY_REGISTERS
                                 ? "{\"error\":\"invalid_register_query\"}"
                                 : "{\"error\":\"invalid_history_query\"}");
    else if (rc == ENOENT)
        neu_http_not_found(aio, "{\"error\":\"unknown_session\"}");
    else if (rc == EBUSY)
        neu_http_conflict(aio, "{\"error\":\"no_result\"}");
    else if (rc == ERANGE)
        neu_http_conflict(aio, "{\"error\":\"revision_changed\"}");
    else if (rc == ENODATA)
        neu_http_conflict(aio, "{\"error\":\"registers_unavailable\"}");
    else if (rc == EIO)
        neu_http_conflict(aio, "{\"error\":\"archive_unavailable\"}");
    else if (rc == EAGAIN)
        neu_http_conflict(aio, "{\"error\":\"archive_busy\"}");
    else if (rc == E2BIG)
        neu_http_bad_request(aio, "{\"error\":\"archive_window_too_wide\"}");
    else
        neu_http_internal_error(aio, "{\"error\":\"no_memory\"}");
    if (view == DISCOVERY_MATCH)
        pthread_mutex_unlock(&matching);
}

void handle_discovery_registers(nng_aio *aio)
{
    query_points(aio, DISCOVERY_REGISTERS);
}

void handle_discovery_snapshot(nng_aio *aio)
{
    query_points(aio, DISCOVERY_SNAPSHOT);
}

void handle_discovery_changes(nng_aio *aio)
{
    query_points(aio, DISCOVERY_CHANGES);
}

void handle_discovery_match(nng_aio *aio)
{
    query_points(aio, DISCOVERY_MATCH);
}

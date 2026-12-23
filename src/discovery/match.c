#include "history.h"
#include <float.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

// Preserve the precision typed on the display. No locale-dependent conversion,
// exponents, whitespace or non-finite literals.
static bool decimal(const char *s, double *value, double *tolerance)
{
    bool negative = *s == '-';
    s += negative;
    if (*s < '0' || *s > '9' || strlen(s) > 32)
        return false;
    double n = 0, divisor = 1;
    bool   fraction = false;
    for (; *s; ++s) {
        if (*s == '.' && !fraction && s[1]) {
            fraction = true;
            continue;
        }
        if (*s < '0' || *s > '9')
            return false;
        n = n * 10 + (*s - '0');
        if (fraction)
            divisor *= 10;
    }
    *value     = (negative ? -n : n) / divisor;
    *tolerance = fraction ? 1 / divisor : 0;
    return true;
}

static bool options(json_t *obj, json_int_t *window, double *tolerance)
{
    json_t *w = json_object_get(obj, "window_ms");
    json_t *t = json_object_get(obj, "tolerance");
    if (w) {
        if (!json_is_integer(w))
            return false;
        *window = json_integer_value(w);
    }
    if (t) {
        if (!json_is_number(t) || json_number_value(t) < 0 ||
            !isfinite(json_number_value(t)))
            return false;
        *tolerance = json_number_value(t);
    }
    return *window >= 0 && *window <= DISCOVERY_WINDOW_MAX;
}

bool match_parse(json_t *request, struct history_query *q)
{
    json_t *   list      = json_object_get(request, "readings");
    json_t *   scales    = json_object_get(request, "scales");
    json_t *   same      = json_object_get(request, "same_point");
    json_int_t window    = 5000;
    double     tolerance = -1;
    q->count             = json_array_size(list);
    q->same_point        = json_is_true(same);
    if (!q->count || q->count > DISCOVERY_MATCH_MAX ||
        (same && !json_is_boolean(same)) || (q->same_point && q->count < 2) ||
        !options(request, &window, &tolerance))
        return false;
    static const double defaults[] = { 1, .1, .01, .001 };
    q->scale_count                 = scales ? json_array_size(scales)
                            : sizeof(defaults) / sizeof(defaults[0]);
    if (!q->scale_count || q->scale_count > DISCOVERY_SCALE_MAX)
        return false;
    for (size_t i = 0; i < q->scale_count; ++i) {
        double scale =
            scales ? json_number_value(json_array_get(scales, i)) : defaults[i];
        if (!(scale > 0) || !isfinite(scale) || scale > 1e9)
            return false;
        for (size_t j = 0; j < i; ++j)
            if (scale == q->scales[j])
                return false;
        q->scales[i] = scale;
    }

    q->from = INT64_MAX;
    for (size_t i = 0; i < q->count; ++i) {
        struct reading *r    = q->readings + i;
        json_t *        item = json_array_get(list, i), *unused;
        const char *    value;
        json_int_t      at, w = window;
        if (json_unpack_ex(item, NULL, JSON_STRICT, "{s:s,s:s,s:I,s?:o,s?:o}",
                           "id", &r->id, "value", &value, "at", &at,
                           "window_ms", &unused, "tolerance", &unused) ||
            !*r->id || strlen(r->id) > 64 || at < 0 ||
            !decimal(value, &r->value, &r->tolerance))
            return false;
        if (tolerance >= 0)
            r->tolerance = tolerance;
        if (!options(item, &w, &r->tolerance))
            return false;
        r->at   = at;
        r->from = at < w ? 0 : at - w;
        r->to   = at > INT64_MAX - w ? INT64_MAX : at + w;
        _Static_assert(DISCOVERY_MATCH_MAX <= 64, "distinct reading bitmap");
        r->value_bit = UINT64_C(1) << i;
        for (size_t j = 0; j < i; ++j) {
            const struct reading *prior = &q->readings[j];
            // Disjoint inclusive windows prevent counting a poll twice.
            if (!strcmp(r->id, prior->id) ||
                (q->same_point && r->from <= prior->to && prior->from <= r->to))
                return false;
            if (r->value == prior->value)
                r->value_bit = prior->value_bit;
        }
        if (r->from < q->from)
            q->from = r->from;
    }
    return true;
}

enum order { AB, BA, ABCD, CDAB, BADC, DCBA, ORDER_COUNT };
enum format { SIGNED, UNSIGNED, REAL, FORMAT_COUNT };

struct candidate {
    const struct discovery_sample *sample;
    double                         value, error, scale;
    int64_t                        distance;
    enum order                     order;
    enum format                    format;
};

static bool better(const struct candidate *a, const struct candidate *b)
{
    if (a->error != b->error)
        return a->error < b->error;
    if (a->distance != b->distance)
        return a->distance < b->distance;
    if (a->sample->index != b->sample->index)
        return a->sample->index < b->sample->index;
    if (a->order != b->order)
        return a->order < b->order;
    if (a->format != b->format)
        return a->format < b->format;
    if (a->scale != b->scale)
        return a->scale > b->scale;
    if (a->sample->at != b->sample->at)
        return a->sample->at > b->sample->at;
    return a->sample->response_id > b->sample->response_id;
}

// Group by address before ranking. Repeated polls of a single interpretation
// occupy one slot regardless of poll frequency.
struct search {
    uint16_t         heads[DISCOVERY_REGISTER_MAX], next[DISCOVERY_SAMPLE_MAX];
    struct candidate best[ORDER_COUNT][FORMAT_COUNT][DISCOVERY_SCALE_MAX];
    struct candidate top[DISCOVERY_MATCH_MAX];
    size_t           count;
    bool             truncated;
};

static void rank_candidate(struct search *search, const struct candidate *c)
{
    size_t n = search->count;
    if (n == DISCOVERY_MATCH_MAX) {
        search->truncated = true;
        if (!better(c, search->top + n - 1))
            return;
        --n;
    } else {
        ++search->count;
    }
    while (n && better(c, search->top + n - 1)) {
        search->top[n] = search->top[n - 1];
        --n;
    }
    search->top[n] = *c;
}

static void consider(struct candidate *best, const struct reading *r,
                     const struct discovery_sample *s, enum order order,
                     enum format fmt, double scale, double value)
{
    if (!isfinite(value))
        return;
    double error = fabs(value - r->value);
    // Allow roundoff in decimal integer scales without broadening a match
    // against zero or treating a nearby IEEE float as an exact decimal.
    double epsilon = fmt == REAL ? 0 : 2 * DBL_EPSILON * fabs(r->value);
    if (error > r->tolerance + epsilon)
        return;
    struct candidate c = { .sample = s,
                           .value  = value,
                           .scale  = scale,
                           .order  = order,
                           .format = fmt,
                           .error  = error <= epsilon ? 0 : error,
                           .distance =
                               s->at > r->at ? s->at - r->at : r->at - s->at };
    if (!best->sample || better(&c, best))
        *best = c;
}

static uint16_t swap_word(uint16_t v)
{
    return (uint16_t)((v >> 8) | (v << 8));
}

static void decode(struct search *search, const struct history_query *q,
                   const struct reading *r, const struct discovery_sample *s,
                   const struct discovery_sample *second, bool joint)
{
    uint32_t a = s->raw, b = second ? second->raw : 0;
    uint32_t x = swap_word(a), y = swap_word(b);
    uint32_t words[] = {
        a, x, (a << 16) | b, (b << 16) | a, (x << 16) | y, (y << 16) | x
    };
    for (int i = AB; i < (second ? ORDER_COUNT : ABCD); ++i) {
        uint32_t u        = words[i];
        bool     negative = u > (i < ABCD ? INT16_MAX : INT32_MAX);
        double   signed_value =
            !negative ? u : u - (i < ABCD ? 65536.0 : 4294967296.0);
        for (size_t j = 0; j < q->scale_count; ++j) {
            double scale = q->scales[j];
            consider(&search->best[i][SIGNED][j], r, s, i, SIGNED, scale,
                     signed_value * scale);
            if (negative || joint)
                consider(&search->best[i][UNSIGNED][j], r, s, i, UNSIGNED,
                         scale, u * scale);
        }
        if (i >= ABCD) {
            float f;
            _Static_assert(sizeof(f) == sizeof(u), "32-bit float required");
            memcpy(&f, &u, sizeof(f));
            consider(&search->best[i][REAL][0], r, s, i, REAL, 1, f);
        }
    }
}

static json_t *render_identity(const struct candidate *c, bool also_unsigned,
                               const struct discovery_registers *table)
{
    static const char *const         orders[] = { "AB",   "BA",   "ABCD",
                                          "CDAB", "BADC", "DCBA" };
    const struct discovery_sample *  s        = c->sample;
    const struct discovery_register *row      = table->rows + s->index;
    const char *                     u = c->order < ABCD ? "UINT16" : "UINT32";
    const char *                     type = c->format == REAL
        ? "FLOAT"
        : c->format == UNSIGNED ? u : c->order < ABCD ? "INT16" : "INT32";
    return json_pack("{s:s,s:i,s:s,s:o,s:s,s:f}", "area",
                     discovery_area_name(row->area), "address",
                     (int) row->address, "type", type, "also",
                     also_unsigned ? json_pack("[s]", u) : json_array(),
                     "order", orders[c->order], "scale", c->scale);
}

static json_t *render_candidate(const struct candidate *          c,
                                const struct discovery_registers *table)
{
    json_t *obj =
        render_identity(c, c->format == SIGNED && c->value >= 0, table);
    if (!obj || json_object_set_new(obj, "value", json_real(c->value)) ||
        json_object_set_new(obj, "at", json_integer(c->sample->at)) ||
        json_object_set_new(obj, "error", json_real(c->error)) ||
        json_object_set_new(obj, "response_id",
                            json_integer(c->sample->response_id))) {
        json_decref(obj);
        return NULL;
    }
    return obj;
}

static bool match_row(struct search *search, const struct history_query *q,
                      const struct reading *            r,
                      const struct discovery_registers *table, size_t i,
                      bool joint)
{
    bool gap = false;
    memset(search->best, 0, sizeof(search->best));
    const struct discovery_register *row = table->rows + i;
    for (size_t pos = search->heads[i]; pos; pos = search->next[pos - 1]) {
        const struct discovery_sample *s = table->history + pos - 1;
        if (s->kind == SAMPLE_GAP && s->prior_at < r->to && s->at > r->from)
            gap = true;
        if (s->at > r->to)
            continue;
        if (s->at < r->from)
            break;
        const struct discovery_sample *second = NULL;
        if (pos < table->header.samples) {
            const struct discovery_sample *  next  = s + 1;
            const struct discovery_register *other = table->rows + next->index;
            if (s->at == next->at && s->response_id == next->response_id &&
                history_selected(&q->filter, other) &&
                other->area == row->area && other->address == row->address + 1)
                second = next;
        }
        decode(search, q, r, s, second, joint);
    }
    return gap;
}

static json_t *find_matches(struct search *                   search,
                            const struct history_query *      q,
                            const struct reading *            r,
                            const struct discovery_registers *table)
{
    search->count     = 0;
    search->truncated = false;
    bool gap          = false;
    for (size_t i = 0; i < table->header.count; ++i) {
        if (!search->heads[i])
            continue;
        gap |= match_row(search, q, r, table, i, false);
        for (int o = 0; o < ORDER_COUNT; ++o)
            for (int f = 0; f < FORMAT_COUNT; ++f)
                for (size_t j = 0; j < q->scale_count; ++j) {
                    const struct candidate *c = &search->best[o][f][j];
                    if (c->sample)
                        rank_candidate(search, c);
                }
    }
    bool lost =
        table->header.evicted && r->from <= table->header.evicted_through;
    json_t *result = json_pack(
        "{s:s,s:b,s:b,s:b,s:[]}", "id", r->id, "truncated", search->truncated,
        "history_truncated", lost, "in_gap", gap || lost, "candidates");
    if (!result)
        return NULL;
    for (size_t i = 0; i < search->count; ++i) {
        if (json_array_append_new(json_object_get(result, "candidates"),
                                  render_candidate(&search->top[i], table))) {
            json_decref(result);
            return NULL;
        }
    }
    return result;
}

// Aggregate all interpretations of one address before applying the output
// limit. An address may be absent from every single-reading top 50 yet be
// the only one that tracks a changing display across observations.
struct support {
    struct candidate key;
    uint64_t         responses[DISCOVERY_MATCH_MAX];
    uint64_t         values;
    size_t           hits;
    bool             negative, also_unsigned;
};

struct consensus {
    struct support row[ORDER_COUNT][FORMAT_COUNT][DISCOVERY_SCALE_MAX];
    struct support top[DISCOVERY_MATCH_MAX];
    size_t         count;
    bool           truncated;
};

static bool stronger(const struct support *a, const struct support *b)
{
    if (a->hits != b->hits)
        return a->hits > b->hits;
    int av = __builtin_popcountll(a->values),
        bv = __builtin_popcountll(b->values);
    if (av != bv)
        return av > bv;
    // With equal support, ordering by totals also orders by means.
    return better(&a->key, &b->key);
}

static void rank_support(struct consensus *all, const struct support *s)
{
    size_t n = all->count;
    if (n == DISCOVERY_MATCH_MAX) {
        all->truncated = true;
        if (!stronger(s, all->top + n - 1))
            return;
        --n;
    } else {
        ++all->count;
    }
    while (n && stronger(s, all->top + n - 1)) {
        all->top[n] = all->top[n - 1];
        --n;
    }
    all->top[n] = *s;
}

static void combine_row(struct consensus *all, struct search *search,
                        const struct history_query *      q,
                        const struct discovery_registers *table, size_t row)
{
    memset(all->row, 0, sizeof(all->row));
    for (size_t i = 0; i < q->count; ++i) {
        const struct reading *r = &q->readings[i];
        match_row(search, q, r, table, row, true);
        for (int o = 0; o < ORDER_COUNT; ++o)
            for (int f = 0; f < FORMAT_COUNT; ++f)
                for (size_t j = 0; j < q->scale_count; ++j) {
                    const struct candidate *c = &search->best[o][f][j];
                    if (!c->sample)
                        continue;
                    struct support *s = &all->row[o][f][j];
                    if (!s->hits)
                        s->key = *c;
                    else {
                        s->key.error += c->error;
                        s->key.distance += c->distance;
                    }
                    s->responses[i] = c->sample->response_id;
                    s->hits++;
                    s->values |= r->value_bit;
                    s->negative |= c->value < 0;
                }
    }
    for (int o = 0; o < ORDER_COUNT; ++o)
        for (size_t j = 0; j < q->scale_count; ++j) {
            struct support *a = &all->row[o][SIGNED][j];
            struct support *b = &all->row[o][UNSIGNED][j];
            // Signed and unsigned may separate when the high bit changes.
            a->also_unsigned = a->hits >= 2 && !a->negative &&
                !memcmp(a->responses, b->responses, sizeof(a->responses));
            for (int f = 0; f < FORMAT_COUNT; ++f) {
                struct support *s = &all->row[o][f][j];
                if (s->hits < 2 || (s == b && a->also_unsigned))
                    continue;
                rank_support(all, s);
            }
        }
}

static json_t *render_support(const struct support *s, size_t count,
                              const struct discovery_registers *table)
{
    json_t *obj = render_identity(&s->key, s->also_unsigned, table);
    if (!obj || json_object_set_new(obj, "matched", json_integer(s->hits)) ||
        json_object_set_new(obj, "distinct_values",
                            json_integer(__builtin_popcountll(s->values))) ||
        json_object_set_new(obj, "support_ratio",
                            json_real((double) s->hits / count)) ||
        json_object_set_new(obj, "mean_error",
                            json_real(s->key.error / s->hits)) ||
        json_object_set_new(obj, "mean_offset_ms",
                            json_real((double) s->key.distance / s->hits)) ||
        json_object_set_new(obj, "response_ids", json_array()))
        goto fail;
    for (size_t i = 0; i < count; ++i) {
        if (json_array_append_new(
                json_object_get(obj, "response_ids"),
                s->responses[i] ? json_integer(s->responses[i]) : json_null()))
            goto fail;
    }
    return obj;
fail:
    json_decref(obj);
    return NULL;
}

static json_t *find_consensus(struct search *                   search,
                              const struct history_query *      q,
                              const struct discovery_registers *table)
{
    struct consensus *all = calloc(1, sizeof(*all));
    if (!all)
        return NULL;
    for (size_t i = 0; i < table->header.count; ++i)
        if (search->heads[i])
            combine_row(all, search, q, table, i);
    json_t *obj = json_pack("{s:i,s:b,s:[]}", "readings", (int) q->count,
                            "truncated", all->truncated, "candidates");
    for (size_t i = 0; obj && i < all->count; ++i)
        if (json_array_append_new(
                json_object_get(obj, "candidates"),
                render_support(all->top + i, q->count, table))) {
            json_decref(obj);
            obj = NULL;
        }
    free(all);
    return obj;
}

int match_render(json_t *doc, const struct history_query *q,
                 const struct discovery_registers *table)
{
    if (json_object_set_new(doc, "results", json_array()))
        return -1;
    struct search *search = calloc(1, sizeof(*search));
    if (!search)
        return -1;
    // One-based links walk each word newest first. Sample order in the table
    // remains (timestamp, response, address) for the two-word check.
    for (size_t i = 0; i < table->header.samples; ++i) {
        const struct discovery_sample *  s   = table->history + i;
        const struct discovery_register *row = table->rows + s->index;
        if (row->area < REGISTER_HOLDING || !history_selected(&q->filter, row))
            continue;
        search->next[i]         = search->heads[s->index];
        search->heads[s->index] = i + 1;
    }
    int rc = 0;
    for (size_t i = 0; !rc && i < q->count; ++i) {
        json_t *result = find_matches(search, q, q->readings + i, table);
        bool    gap    = json_is_true(json_object_get(result, "in_gap"));
        rc = json_array_append_new(json_object_get(doc, "results"), result) ||
            (gap && json_object_set_new(doc, "in_gap", json_true()));
    }
    if (!rc && q->same_point)
        rc = json_object_set_new(doc, "consensus",
                                 find_consensus(search, q, table));
    free(search);
    return rc;
}

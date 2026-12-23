#include "discovery_chunk.h"
#include <errno.h>
#include <string.h>

// In a valid chunk there are exactly three string keys, two integers, and
// one string value. For a large unescaped Base64 value let Jansson check the
// same envelope with an empty string, then decode directly from the HTTP body.
// Backslashes or unusual layouts always go through the full JSON parser.
static const char *payload(const char *body, size_t size, size_t *length)
{
    if (size <= DISCOVERY_CHUNK_METADATA || memchr(body, '\\', size))
        return NULL;
    const char *end = body + size;
    const char *p   = body;
    for (int i = 0; i < 4 && p < end; ++i) {
        const char *open = memchr(p, '"', end - p);
        if (!open)
            break;
        const char *close = memchr(open + 1, '"', end - open - 1);
        if (!close)
            break;
        p        = close + 1;
        size_t n = close - open - 1;
        if (n <= DISCOVERY_CHUNK_METADATA ||
            size - n > DISCOVERY_CHUNK_METADATA)
            continue;
        // Removing only printable ASCII inside an unescaped string preserves
        // JSON syntax and UTF-8 validation. The decoder checks the alphabet,
        // exact length, padding and unused bits.
        for (const char *c = open + 1; c < close; ++c) {
            if ((unsigned char) *c < 0x20 || (unsigned char) *c >= 0x7f)
                return NULL;
        }
        *length = n;
        return open + 1;
    }
    return NULL;
}

int discovery_chunk_request(const char *body, size_t size,
                            struct discovery_progress *progress)
{
    if (!body || !size || size > DISCOVERY_CHUNK_BODY)
        return EINVAL;

    size_t      length = 0;
    const char *raw    = payload(body, size, &length);
    char        metadata[DISCOVERY_CHUNK_METADATA];
    if (raw) {
        size_t prefix = raw - body;
        memcpy(metadata, body, prefix);
        memcpy(metadata + prefix, raw + length, size - prefix - length);
        body = metadata;
        size -= length;
    }
    json_t *    doc = json_loadb(body, size, JSON_REJECT_DUPLICATES, NULL);
    json_int_t  id, seq;
    const char *encoded;
    int         rc = EINVAL;
    if (doc &&
        !json_unpack_ex(doc, NULL, JSON_STRICT, "{s:I,s:I,s:s}", "session", &id,
                        "seq", &seq, "data", &encoded) &&
        id > 0 && seq >= 0 && seq < DISCOVERY_FILE_MAX && (!raw || !*encoded)) {
        rc = discovery_import_chunk(id, (size_t) seq, raw ? raw : encoded,
                                    raw ? length : strlen(encoded), progress);
    }
    json_decref(doc);
    return rc;
}

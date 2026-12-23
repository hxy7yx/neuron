#define _GNU_SOURCE
#include "storage.h"
#include "result_io.h"
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

enum { DISK_VERSION = 0x4e444301, RESERVE = 16 * 1024 * 1024 };
#define LAST_ID 9007199254740991LL
#define CHECKPOINT_MAX                               \
    (DISCOVERY_BODY_MAX + sizeof(struct saved_job) + \
     sizeof(struct discovery_registers) + DISCOVERY_SHA256_SIZE)
_Static_assert(sizeof(struct archive_page) * DISCOVERY_ARCHIVE_PAGES +
                       CHECKPOINT_MAX <=
                   64 * 1024 * 1024,
               "session exceeds the disk budget");

static void filename(char *name, const char *prefix, unsigned slot)
{
    snprintf(name, 32, "%s-%u", prefix, slot);
}

static bool room(int fd, size_t bytes)
{
    struct statfs fs;
    struct rlimit limit;
    return !getrlimit(RLIMIT_FSIZE, &limit) && limit.rlim_cur >= bytes &&
        !fstatfs(fd, &fs) && fs.f_bsize > 0 &&
        fs.f_bavail >= (bytes + RESERVE - 1) / fs.f_bsize + 1;
}

static int open_record(int dir, const char *name, size_t limit, size_t *size)
{
    int fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
        st.st_uid != geteuid() || (st.st_mode & 077) || st.st_size < 0 ||
        (uint64_t) st.st_size > limit) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    *size = st.st_size;
    return fd;
}

// The directory is locked for the gateway lifetime. Only the current job's
// storage writer can publish a replacement. A failed write leaves the last
// committed revision intact.
static bool commit(int dir, const char *name, struct iovec *parts, int count)
{
    size_t size = 0;
    for (int i = 0; i < count; ++i)
        size += parts[i].iov_len;
    if (!room(dir, size))
        return false;
    int fd = openat(dir, ".saving",
                    O_CLOEXEC | O_NOFOLLOW | O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        return false;
    bool ok = writev(fd, parts, count) == (ssize_t) size && !fdatasync(fd);
    if (close(fd))
        ok = false;
    if (!ok || renameat(dir, ".saving", dir, name)) {
        unlinkat(dir, ".saving", 0);
        return false;
    }
    return !fsync(dir);
}

int storage_open(json_int_t *latest)
{
    const char *path = getenv(DISCOVERY_STORAGE);
    if (path && !strcmp(path, "off"))
        return -1;
    // An operator may provide an existing private directory. Never create
    // directories from request metadata or follow the final path component.
    int dir;
    if (path && *path) {
        if (*path != '/')
            return -1;
        dir = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    } else {
        int parent = open("persistence",
                          O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (parent < 0)
            return -1;
        if (mkdirat(parent, "discovery", 0700) && errno != EEXIST) {
            close(parent);
            return -1;
        }
        dir = openat(parent, "discovery",
                     O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        close(parent);
    }
    if (dir < 0)
        return -1;
    struct stat st;
    if (fstat(dir, &st) || st.st_uid != geteuid() || (st.st_mode & 077) ||
        flock(dir, LOCK_EX | LOCK_NB))
        goto fail;
    uint64_t seq[2];
    size_t   size;
    int      fd = open_record(dir, "sequence", sizeof(seq), &size);
    if (fd >= 0) {
        bool ok = size == sizeof(seq) &&
            read(fd, seq, size) == (ssize_t) size && seq[0] == ~seq[1] &&
            seq[0] <= LAST_ID;
        close(fd);
        if (!ok)
            goto fail;
        if ((json_int_t) seq[0] > *latest)
            *latest = seq[0];
    } else if (errno != ENOENT)
        goto fail;
    unlinkat(dir, ".saving", 0);
    return dir;
fail:
    close(dir);
    return -1;
}

void storage_discard(int dir, unsigned slot)
{
    char name[32];
    filename(name, "checkpoint", slot);
    unlinkat(dir, name, 0);
    filename(name, "samples", slot);
    unlinkat(dir, name, 0);
}

bool storage_begin(int dir, json_int_t id)
{
    uint64_t     seq[] = { id, ~(uint64_t) id };
    struct iovec part  = { seq, sizeof(seq) };
    if (dir < 0 || !commit(dir, "sequence", &part, 1))
        return false;
    storage_discard(dir, id % DISCOVERY_SLOTS);
    return true;
}

void checkpoint_free(struct checkpoint *cp)
{
    free(cp->body);
    free(cp->table);
    *cp = (struct checkpoint) { 0 };
}

bool storage_save(int dir, struct checkpoint *cp)
{
    struct saved_job *          m = &cp->meta;
    struct discovery_registers *t = cp->table;
    m->version                    = DISK_VERSION;
    m->size                       = sizeof(*m);
    m->saved_at                   = time(NULL);
    m->body_size                  = cp->body ? strlen(cp->body) : 0;
    m->table_size                 = 0;
    struct iovec parts[6] = { { m, sizeof(*m) }, { cp->body, m->body_size } };
    int          n        = 2;
    if (t) {
        parts[n++] = (struct iovec) { &t->header, sizeof(t->header) };
        parts[n++] =
            (struct iovec) { t->rows, t->header.count * sizeof(t->rows[0]) };
        parts[n++] =
            (struct iovec) { t->history,
                             t->header.samples * sizeof(t->history[0]) };
        for (int i = 2; i < n; ++i)
            m->table_size += parts[i].iov_len;
    }
    uint8_t     hash[DISCOVERY_SHA256_SIZE];
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    bool        ok  = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1;
    for (int i = 0; ok && i < n; ++i)
        if (parts[i].iov_len)
            ok =
                EVP_DigestUpdate(ctx, parts[i].iov_base, parts[i].iov_len) == 1;
    ok = ok && EVP_DigestFinal_ex(ctx, hash, NULL) == 1;
    EVP_MD_CTX_free(ctx);
    parts[n++] = (struct iovec) { hash, sizeof(hash) };
    char name[32];
    filename(name, "checkpoint", m->id % DISCOVERY_SLOTS);
    return ok && commit(dir, name, parts, n);
}

static bool valid_text(const char *text, size_t size)
{
    if (!memchr(text, 0, size))
        return false;
    json_t *s = json_string(text);
    if (!s)
        return false;
    json_decref(s);
    return true;
}

static bool valid_meta(const struct saved_job *m, unsigned slot)
{
    if (m->version != DISK_VERSION || m->size != sizeof(*m) || m->id < 1 ||
        m->id > LAST_ID || m->id % DISCOVERY_SLOTS != slot ||
        m->saved_at <= 0 || m->revision < 0 || m->revision > LAST_ID ||
        m->published_at < 0 || m->elapsed < 0 || m->cpu_us < 0 ||
        m->peak_rss_kib < 0 || m->result_session < 0 ||
        m->result_session > m->id || m->seconds > DISCOVERY_MAX_SECONDS ||
        m->pages > INT64_MAX / DISCOVERY_BATCH || m->final > 1 ||
        m->chunked > 1 || m->reusable > 1 ||
        m->body_size > DISCOVERY_BODY_MAX ||
        m->table_size > sizeof(struct discovery_registers) ||
        (!!m->revision != !!m->body_size) ||
        (!m->body_size && (m->final || m->table_size)) ||
        m->total > DISCOVERY_FILE_MAX || m->received > m->total ||
        m->processed > m->received || m->next_seq > m->received ||
        (m->seconds && (m->total || m->chunked || m->reusable)) ||
        !valid_text(m->state, sizeof(m->state)) ||
        !valid_text(m->reason, sizeof(m->reason)) ||
        !valid_text(m->filename, sizeof(m->filename)) ||
        !valid_text(m->network, sizeof(m->network)) ||
        !valid_text(m->request_id, sizeof(m->request_id)))
        return false;
    if (m->reusable &&
        (strcmp(m->state, "completed") || !m->final || !m->table_size ||
         !m->total || m->received != m->total))
        return false;
    return (!strcmp(m->state, "completed") && m->final) ||
        (!strcmp(m->state, "partial") && m->final) ||
        !strcmp(m->state, "cancelled") || !strcmp(m->state, "failed") ||
        (!strcmp(m->state, "interrupted") && !m->final) ||
        (!strcmp(m->state, "reused") && m->chunked && !m->body_size &&
         m->result_session && m->result_session < m->id);
}

static bool valid_inventory(const char *body, size_t size)
{
    json_t *doc = json_loadb(body, size, JSON_REJECT_DUPLICATES, NULL);
    bool    ok  = doc && body[0] == '{' && body[size - 1] == '}' &&
        !memchr(body, 0, size) &&
        json_is_array(json_object_get(doc, "devices")) &&
        json_is_array(json_object_get(doc, "hosts")) &&
        json_is_object(json_object_get(doc, "diagnostics")) &&
        !json_object_get(doc, "session") && !json_object_get(doc, "revision") &&
        !json_object_get(doc, "state") &&
        !json_object_get(doc, "published_at") &&
        !json_object_get(doc, "final") && !json_object_get(doc, "mode");
    json_decref(doc);
    return ok;
}

bool storage_load(int dir, unsigned slot, struct checkpoint *out)
{
    char name[32];
    filename(name, "checkpoint", slot);
    size_t size;
    int    fd = open_record(dir, name, CHECKPOINT_MAX, &size);
    if (fd < 0)
        return false;
    uint8_t *         bytes = malloc(size);
    uint8_t           hash[DISCOVERY_SHA256_SIZE];
    struct saved_job *m  = &out->meta;
    bool              ok = false;
    if (!bytes || size < sizeof(*m) + sizeof(hash) ||
        read(fd, bytes, size) != (ssize_t) size ||
        discovery_digest(bytes, size - sizeof(hash), hash) ||
        memcmp(bytes + size - sizeof(hash), hash, sizeof(hash)))
        goto done;
    memcpy(m, bytes, sizeof(*m));
    if (!valid_meta(m, slot) ||
        sizeof(*m) + m->body_size + m->table_size + sizeof(hash) != size)
        goto done;
    if (m->body_size) {
        const char *body = (const char *) bytes + sizeof(*m);
        if (!valid_inventory(body, m->body_size) ||
            !(out->body = strndup(body, m->body_size)))
            goto done;
    }
    if (m->table_size) {
        out->table =
            discovery_read_saved(fd, sizeof(*m) + m->body_size, m->table_size);
        if (!out->table)
            goto done;
    }
    ok = true;
done:
    close(fd);
    free(bytes);
    if (!ok)
        checkpoint_free(out);
    return ok;
}

int archive_create(int dir, json_int_t id)
{
    char name[32];
    filename(name, "samples", id % DISCOVERY_SLOTS);
    if (!room(dir, sizeof(struct archive_page) * DISCOVERY_ARCHIVE_PAGES))
        return -1;
    return openat(dir, name,
                  O_CLOEXEC | O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0600);
}

static int page_digest(const struct archive_page *page, uint8_t *hash)
{
    return discovery_digest(&page->id, sizeof(*page) - sizeof(page->digest),
                            hash);
}

bool archive_append(int fd, struct archive_page *page)
{
    size_t offset = (page->number % DISCOVERY_ARCHIVE_PAGES) * sizeof(*page);
    if (!(page->number % 32) && !room(fd, 1024 * 1024))
        return false;
    return !page_digest(page, page->digest) &&
        pwrite(fd, page, sizeof(*page), offset) == sizeof(*page);
}

// Read only the prefix already evicted by this exact inventory revision.
// A newer page, torn write, or reused slot cannot silently become old data.
int archive_visit(int dir, json_int_t id,
                  const struct discovery_registers *table,
                  archive_visitor visitor, void *ctx, uint64_t *lost,
                  int64_t *through)
{
    uint64_t n = table->header.evicted;
    *lost      = 0;
    *through   = 0;
    if (!n)
        return 0;
    char name[32];
    filename(name, "samples", id % DISCOVERY_SLOTS);
    size_t size;
    int    fd = open_record(dir, name,
                         sizeof(struct archive_page) * DISCOVERY_ARCHIVE_PAGES,
                         &size);
    if (fd < 0)
        return EIO;
    uint16_t order[DISCOVERY_REGISTER_MAX];
    for (unsigned i = 0; i < table->header.count; ++i)
        order[table->rows[i].index] = i;
    struct archive_page *page  = malloc(sizeof(*page));
    int                  rc    = page ? 0 : ENOMEM;
    uint64_t             pages = (n + DISCOVERY_BATCH - 1) / DISCOVERY_BATCH;
    uint64_t             first =
        pages > DISCOVERY_ARCHIVE_PAGES ? pages - DISCOVERY_ARCHIVE_PAGES : 0;
    *lost = first * DISCOVERY_BATCH;
    for (uint64_t j = first; !rc && j < pages; ++j) {
        uint8_t hash[DISCOVERY_SHA256_SIZE];
        size_t  offset = (j % DISCOVERY_ARCHIVE_PAGES) * sizeof(*page);
        if (pread(fd, page, sizeof(*page), offset) != sizeof(*page) ||
            page->id != (uint64_t) id || page->number != j ||
            page->lost_through < *through ||
            page->lost_through > table->header.evicted_through ||
            page_digest(page, hash) ||
            memcmp(hash, page->digest, sizeof(hash))) {
            rc = EIO;
            break;
        }
        *through = page->lost_through;
        for (unsigned i = 0;
             !rc && i < DISCOVERY_BATCH && j * DISCOVERY_BATCH + i < n; ++i) {
            struct discovery_sample *s = &page->samples[i];
            if (s->index >= table->header.count) {
                rc = EIO;
                break;
            }
            s->index = order[s->index];
            if (!discovery_sample_valid(s, table)) {
                rc = EIO;
                break;
            }
            rc = visitor(ctx, s);
        }
    }
    free(page);
    close(fd);
    return rc;
}

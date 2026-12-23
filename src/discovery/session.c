#define _GNU_SOURCE
#include "session.h"
#include "budget.h"
#include "history.h"
#include "result_io.h"
#include "storage.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { HISTORY = DISCOVERY_SLOTS };
struct worker_usage {
    bool       recorded;
    json_int_t cpu_us, peak_rss_kib;
};

struct change {
    json_int_t base, published_at;
    char *     body;
};

struct job {
    json_int_t                  id, revision, published_at;
    bool                        final;
    int                         seconds;
    char                        iface[IF_NAMESIZE];
    const char *                state, *reason;
    char *                      result;
    struct discovery_registers *registers;
    struct discovery_import     file;
    struct worker_usage         usage;
    struct change               changes[DISCOVERY_DELTA_HISTORY];
    int64_t                     started, elapsed;
    size_t                      received, next_seq, processed;
    uint8_t                     digest[DISCOVERY_SHA256_SIZE];
    bool                        chunked, reusable;
    json_int_t                  result_session;
    // Only the current job owns an open input. A writer pins the stage
    // while the supervisor handles cancellation and expiry.
    int                      input_fd;
    struct discovery_upload *stage;
    bool                     writing;
    int64_t                  expires, upload_deadline;
    bool                     persistent, restored, sealing, save_error;
    int64_t                  saved_at, saved_revision;
    uint64_t                 pages;
    char                     saved_reason[64];
};

// Only this lock protects the history and the lifecycle. Driver callbacks,
// adapters, the configuration database and the message queues never use it.
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  idle;
static bool            initialized;
static struct job      history[HISTORY];
static json_int_t      latest;
static bool            accepting, busy, cancel;
static bool            closing;
static int             storage_dir = -1;

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

// Snapshot the session under its own lock. All file writes, hashes and
// durability barriers run after releasing it. The busy slot pins the job.
static void save_job(struct job *job, bool terminal)
{
    struct checkpoint cp = { 0 };
    struct saved_job *m  = &cp.meta;
    pthread_mutex_lock(&lock);
    m->id             = job->id;
    m->seconds        = job->seconds;
    m->revision       = job->revision;
    m->published_at   = job->published_at;
    m->elapsed        = terminal ? job->elapsed : now_ms() - job->started;
    m->final          = terminal && job->final;
    m->total          = job->file.total;
    m->received       = job->received;
    m->processed      = job->processed;
    m->chunked        = job->chunked;
    m->next_seq       = job->next_seq;
    m->reusable       = terminal && job->reusable;
    m->result_session = terminal ? job->result_session : 0;
    m->pages          = job->pages;
    m->cpu_us         = job->usage.cpu_us;
    m->peak_rss_kib   = job->usage.peak_rss_kib;
    snprintf(m->state, sizeof(m->state), "%s",
             terminal ? job->state : "interrupted");
    snprintf(m->reason, sizeof(m->reason), "%s",
             !terminal ? "gateway_restart" : job->reason ? job->reason : "");
    snprintf(m->filename, sizeof(m->filename), "%s", job->file.filename);
    snprintf(m->network, sizeof(m->network), "%s", job->file.network);
    snprintf(m->request_id, sizeof(m->request_id), "%s", job->file.request_id);
    if (m->reusable)
        memcpy(m->digest, job->digest, sizeof(m->digest));
    if (job->result)
        cp.body = strdup(job->result);
    if (job->registers) {
        cp.table = malloc(sizeof(*cp.table));
        if (cp.table) {
            const struct discovery_registers *src = job->registers;
            cp.table->header                      = src->header;
            memcpy(cp.table->rows, src->rows,
                   src->header.count * sizeof(src->rows[0]));
            memcpy(cp.table->history, src->history,
                   src->header.samples * sizeof(src->history[0]));
        }
    }
    bool ok = (!job->result || cp.body) && (!job->registers || cp.table);
    pthread_mutex_unlock(&lock);
    ok = ok && storage_save(storage_dir, &cp);
    pthread_mutex_lock(&lock);
    job->save_error = !ok;
    if (ok) {
        job->saved_at       = m->saved_at;
        job->saved_revision = m->revision;
    }
    pthread_mutex_unlock(&lock);
    checkpoint_free(&cp);
}

static void restore_jobs(void)
{
    storage_dir = storage_open(&latest);
    if (storage_dir < 0)
        return;
    struct checkpoint saved[HISTORY] = { 0 };
    for (unsigned i = 0; i < HISTORY; ++i) {
        if (storage_load(storage_dir, i, &saved[i]) &&
            saved[i].meta.id > latest)
            latest = saved[i].meta.id;
    }
    for (unsigned i = 0; i < HISTORY; ++i) {
        struct checkpoint cp = saved[i];
        if (!cp.meta.id)
            continue;
        const struct saved_job *m = &cp.meta;
        if (m->id > latest || latest - m->id >= HISTORY ||
            time(NULL) - m->saved_at >= DISCOVERY_RETENTION_S) {
            checkpoint_free(&cp);
            storage_discard(storage_dir, i);
            continue;
        }
        struct job *job = &history[i];
        *job            = (struct job) { .id             = m->id,
                              .seconds        = m->seconds,
                              .revision       = m->revision,
                              .published_at   = m->published_at,
                              .elapsed        = m->elapsed,
                              .final          = m->final,
                              .received       = m->received,
                              .processed      = m->processed,
                              .chunked        = m->chunked,
                              .reusable       = m->reusable,
                              .next_seq       = m->next_seq,
                              .result_session = m->result_session,
                              .result         = cp.body,
                              .registers      = cp.table,
                              .input_fd       = -1,
                              .persistent     = true,
                              .restored       = true,
                              .saved_revision = m->revision,
                              .saved_at       = m->saved_at,
                              .pages          = m->pages };
        job->usage      = (struct worker_usage) { m->cpu_us || m->peak_rss_kib,
                                             m->cpu_us, m->peak_rss_kib };
        memcpy(job->saved_reason, m->reason, sizeof(job->saved_reason));
        static const char *const states[] = { "completed", "partial",
                                              "failed",    "cancelled",
                                              "reused",    "interrupted" };
        for (size_t k = 0; k < sizeof(states) / sizeof(states[0]); ++k)
            if (!strcmp(m->state, states[k]))
                job->state = states[k];
        job->reason     = *job->saved_reason ? job->saved_reason : NULL;
        job->file.total = m->total;
        memcpy(job->file.filename, m->filename, sizeof(job->file.filename));
        memcpy(job->file.network, m->network, sizeof(job->file.network));
        memcpy(job->file.request_id, m->request_id,
               sizeof(job->file.request_id));
        memcpy(job->digest, m->digest, sizeof(job->digest));
    }
}

// A separate receiver keeps disk latency out of the worker watchdog. The
// worker gets only a bounded local sender, never a storage path or directory.
struct recorder {
    pthread_t   thread;
    struct job *job;
    int         input;
};

static void *record_pages(void *arg)
{
    struct recorder *    rec   = arg;
    struct job *         job   = rec->job;
    struct pollfd        input = { .fd = rec->input, .events = POLLIN };
    size_t               used  = 0;
    struct archive_page *page  = calloc(1, sizeof(*page));
    int64_t              maxima[DISCOVERY_ARCHIVE_PAGES] = { 0 };
    int                  fd                              = -1;
    int64_t              check = 0, next_save = 0;
    bool                 failed = !page;
    for (;;) {
        int rc = poll(&input, 1, 150);
        if (rc < 0 && errno == EINTR)
            continue;
        if (rc < 0)
            break;
        if (rc) {
            if (failed)
                break;
            ssize_t n = read(input.fd, (uint8_t *) page->samples + used,
                             sizeof(page->samples) - used);
            if (n < 0 && (errno == EINTR || errno == EAGAIN))
                continue;
            if (n <= 0)
                break;
            used += n;
            if (used != sizeof(page->samples))
                continue;
            used = 0;
            if (fd < 0)
                fd = archive_create(storage_dir, job->id);
            page->id    = job->id;
            size_t slot = page->number % DISCOVERY_ARCHIVE_PAGES;
            if (maxima[slot] > page->lost_through)
                page->lost_through = maxima[slot];
            maxima[slot] = 0;
            for (size_t i = 0; i < DISCOVERY_BATCH; ++i)
                if (page->samples[i].at > maxima[slot])
                    maxima[slot] = page->samples[i].at;
            if (fd < 0 || !archive_append(fd, page)) {
                failed = true;
                break;
            }
            pthread_mutex_lock(&lock);
            job->pages = ++page->number;
            pthread_mutex_unlock(&lock);
        }
        int64_t now = now_ms();
        if (job->seconds && now >= check && now >= next_save) {
            check = now + 150;
            pthread_mutex_lock(&lock);
            bool changed = job->revision > job->saved_revision;
            pthread_mutex_unlock(&lock);
            if (changed) {
                if (fd >= 0 && fdatasync(fd))
                    failed = true;
                save_job(job, false);
                next_save = now + DISCOVERY_SAVE_MS;
            }
        }
    }
    if (fd >= 0) {
        if (fdatasync(fd))
            failed = true;
        close(fd);
    }
    if (failed) {
        pthread_mutex_lock(&lock);
        job->pages = 0;
        pthread_mutex_unlock(&lock);
    }
    free(page);
    close(rec->input);
    return NULL;
}

static int start_recorder(struct recorder *rec, struct job *job)
{
    int pair[2];
    if (pipe2(pair, O_NONBLOCK | O_CLOEXEC))
        return -1;
    int out = fcntl(pair[1], F_DUPFD_CLOEXEC, DISCOVERY_ARCHIVE_FD + 1);
    close(pair[1]);
    rec->input = pair[0];
    rec->job   = job;
    if (out < 0 || pthread_create(&rec->thread, NULL, record_pages, rec)) {
        if (out >= 0)
            close(out);
        close(pair[0]);
        return -1;
    }
    return out;
}

// Called with lock held. Keep the slot reserved until its terminal checkpoint
// has been committed or explicitly reported as memory-only.
static void finish_job(struct job *job)
{
    if (closing) {
        job->state    = "interrupted";
        job->reason   = "gateway_restart";
        job->final    = false;
        job->reusable = false;
    }
    if (job->persistent) {
        job->sealing = true;
        pthread_mutex_unlock(&lock);
        save_job(job, true);
        pthread_mutex_lock(&lock);
        job->sealing = false;
    }
    busy = false;
    pthread_cond_broadcast(&idle);
}

static int anonymous_file(const char *name)
{
    int fd = memfd_create(name, MFD_CLOEXEC);
    // Prevent remapping one child descriptor over another action's source.
    if (fd >= 0 && fd <= DISCOVERY_ARCHIVE_FD) {
        int copy = fcntl(fd, F_DUPFD_CLOEXEC, DISCOVERY_ARCHIVE_FD + 1);
        close(fd);
        return copy;
    }
    return fd;
}

static pid_t launch(int seconds, const char *device, int in, int out,
                    int registers, int preview, int archive)
{
    char    path[PATH_MAX], duration[16];
    ssize_t len = readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (len <= 0 || (size_t) len >= sizeof(path) - 1)
        return -1;
    path[len]  = '\0';
    char *name = strrchr(path, '/');
    if (!name || (name + 1 - path) + sizeof(DISCOVERY_WORKER) > sizeof(path))
        return -1;
    memcpy(name + 1, DISCOVERY_WORKER, sizeof(DISCOVERY_WORKER));
    snprintf(duration, sizeof(duration), "%d", seconds);
    char *args[] = { path, duration,
                     archive >= 0 ? DISCOVERY_ARCHIVE_ARG
                                  : registers >= 0
                             ? DISCOVERY_REGISTER_ARG
                             : seconds ? DISCOVERY_SNAPSHOT_ARG : NULL,
                     NULL };
    // Do not forward management secrets or a dynamic loader override.
    char iface[128];
    if (snprintf(iface, sizeof(iface), DISCOVERY_INTERFACE "=%s",
                 device ? device : "") >= (int) sizeof(iface))
        return -1;
    char *                     env[] = { iface, NULL };
    pid_t                      pid   = -1;
    posix_spawn_file_actions_t files;
    if (posix_spawn_file_actions_init(&files))
        return -1;
    if (posix_spawn_file_actions_adddup2(&files, in, STDIN_FILENO) ||
        posix_spawn_file_actions_adddup2(&files, out, STDOUT_FILENO) ||
        posix_spawn_file_actions_addopen(&files, STDERR_FILENO, "/dev/null",
                                         O_WRONLY, 0) ||
        (registers >= 0 &&
         posix_spawn_file_actions_adddup2(&files, registers,
                                          DISCOVERY_REGISTER_FD)) ||
        (preview >= 0 &&
         posix_spawn_file_actions_adddup2(&files, preview,
                                          DISCOVERY_PREVIEW_FD)) ||
        (archive >= 0 &&
         posix_spawn_file_actions_adddup2(&files, archive,
                                          DISCOVERY_ARCHIVE_FD)) ||
        posix_spawn(&pid, path, &files, NULL, args, env))
        pid = -1;
    posix_spawn_file_actions_destroy(&files);
    return pid;
}

// Called under the discovery lock, after the entire document has been copied
// from the child. Clients see the new revision and its bytes together.
static void replace_result(struct job *job, char *body, bool final,
                           struct discovery_registers *registers)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    free(job->result);
    free(job->registers);
    job->registers = registers;
    job->result    = body;
    job->final     = final;
    job->revision++;
    job->published_at = (json_int_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static bool take_snapshot(struct job *job, int fd, int registers_fd)
{
    struct discovery_update update;
    char *body = discovery_read_result(fd, registers_fd, &update);
    if (!body)
        return update.heartbeat;
    pthread_mutex_lock(&lock);
    json_int_t base = job->revision;
    replace_result(job, body, false, update.registers);
    struct change *slot = &job->changes[base % DISCOVERY_DELTA_HISTORY];
    free(slot->body);
    *slot = (struct change) { 0 };
    if (update.delta && base == update.base)
        *slot = (struct change) { base, job->published_at, update.delta };
    else
        free(update.delta);
    pthread_mutex_unlock(&lock);
    return true;
}

// Collect the one worker's usage as part of reaping it. RUSAGE_CHILDREN
// would also include commands launched by the gateway's system metrics.
static pid_t wait_worker(pid_t pid, int *status, int options,
                         struct worker_usage *usage)
{
    struct rusage ru;
    pid_t         rc;
    do {
        rc = wait4(pid, status, options, &ru);
    } while (rc < 0 && errno == EINTR);
    if (rc == pid) {
        usage->recorded = true;
        usage->cpu_us =
            ((json_int_t) ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) * 1000000 +
            ru.ru_utime.tv_usec + ru.ru_stime.tv_usec;
        usage->peak_rss_kib = ru.ru_maxrss;
    }
    return rc;
}

static const char *supervise(pid_t pid, struct job *job, int fd,
                             int registers_fd, bool *partial,
                             struct worker_usage *usage)
{
    int     seconds = job->seconds;
    int64_t start = now_ms(), last_alive = start;
    int64_t deadline = start + (int64_t)(seconds ? seconds + 2 : 10) * 1000;
    bool    long_job = seconds > DISCOVERY_SHORT_SECONDS;
    struct discovery_budget budget = discovery_budget_start(start);
    clockid_t               cpu;
    bool    clock_ok  = !long_job || clock_getcpuclockid(pid, &cpu) == 0;
    int64_t cancel_at = 0;
    int     status;
    for (;;) {
        pid_t rc = wait_worker(pid, &status, WNOHANG, usage);
        if (rc == pid)
            break;
        if (rc < 0)
            return "worker_wait_failed";
        off_t position = seconds ? -1 : lseek(fd, 0, SEEK_CUR);
        pthread_mutex_lock(&lock);
        if (position > 0 && (size_t) position <= job->file.total)
            job->processed = (size_t) position;
        bool stop = cancel;
        pthread_mutex_unlock(&lock);
        int64_t now = now_ms();
        if (stop && !cancel_at) {
            cancel_at = now + 500;
            kill(pid, SIGTERM);
        }
        if (seconds && take_snapshot(job, fd, registers_fd))
            last_alive = now;
        const char *failure = NULL;
        if (now >= deadline || (cancel_at && now >= cancel_at))
            failure = cancel_at ? "cancelled" : "timeout";
        else if (long_job && !cancel_at &&
                 now - last_alive >= DISCOVERY_STALL_MS)
            failure = "worker_stalled";
        else if (long_job && !cancel_at && now - budget.last_ms >= 250) {
            struct timespec ts;
            if (!clock_ok || clock_gettime(cpu, &ts)) {
                // The child can exit between wait4 and clock_gettime.
                rc = wait_worker(pid, &status, WNOHANG, usage);
                if (rc == pid)
                    break;
                if (rc < 0)
                    return "worker_wait_failed";
                failure = "worker_clock_failed";
            } else if (!discovery_budget_charge(&budget, now,
                                                (int64_t) ts.tv_sec * 1000000 +
                                                    ts.tv_nsec / 1000))
                failure = "worker_cpu_limit";
        }
        if (failure) {
            kill(pid, SIGKILL);
            if (wait_worker(pid, &status, 0, usage) != pid)
                return "worker_wait_failed";
            return failure;
        }
        usleep(25000);
    }
    if (!WIFEXITED(status))
        return cancel_at ? "cancelled" : "worker_terminated";
    switch (WEXITSTATUS(status)) {
    case 0:
        return NULL;
    case WORKER_LOSS:
        *partial = true;
        return NULL;
    case WORKER_LIMITS:
        return "worker_limits";
    case WORKER_INTERFACE:
        return "interface_unavailable";
    case WORKER_FORMAT:
        return "unsupported_capture";
    case WORKER_INPUT:
        return "invalid_or_limited_capture";
    default:
        return "worker_output_failed";
    }
}

// The pending writer pins both the stage and the history slot while it
// decodes and writes one chunk outside the mutex. No polling or HTTP traffic
// is needed to expire an abandoned upload.
static bool await_upload(struct job *job)
{
    pthread_mutex_lock(&lock);
    while (job->writing || (!cancel && !job->reason && !job->result_session)) {
        if (job->writing) {
            pthread_cond_wait(&idle, &lock);
            continue;
        }
        int64_t until = job->expires < job->upload_deadline
            ? job->expires
            : job->upload_deadline;
        if (now_ms() >= until) {
            job->reason = "upload_timeout";
            break;
        }
        struct timespec ts = { .tv_sec  = until / 1000,
                               .tv_nsec = (until % 1000) * 1000000 };
        int             rc = pthread_cond_timedwait(&idle, &lock, &ts);
        if (rc && rc != ETIMEDOUT)
            job->reason = "upload_wait_failed";
    }
    bool                     parse = !cancel && job->result_session == job->id;
    struct discovery_upload *pending = job->stage;
    job->stage                       = NULL;
    pthread_mutex_unlock(&lock);
    discovery_upload_free(pending);
    if (parse)
        return true;
    if (job->input_fd >= 0)
        close(job->input_fd);
    pthread_mutex_lock(&lock);
    job->state = cancel ? "cancelled" : job->reason ? "failed" : "reused";
    finish_job(job);
    pthread_mutex_unlock(&lock);
    return false;
}

static void *run(void *arg)
{
    // The busy flag pins this history slot and prevents a second launch.
    struct job *job        = arg;
    bool        persistent = storage_begin(storage_dir, job->id);
    pthread_mutex_lock(&lock);
    job->persistent = persistent;
    job->save_error = storage_dir >= 0 && !persistent;
    pthread_mutex_unlock(&lock);
    if (persistent)
        save_job(job, false);
    if (job->chunked && !await_upload(job))
        return NULL;
    int in           = job->input_fd;
    int out          = anonymous_file("discovery-result");
    int registers_fd = anonymous_file("discovery-registers");
    int preview_fd   = job->seconds && registers_fd >= 0
        ? anonymous_file("discovery-register-preview")
        : -1;
    if (job->seconds && preview_fd < 0 && registers_fd >= 0) {
        close(registers_fd);
        registers_fd = -1;
    }
    struct recorder rec;
    int             channel =
        persistent && registers_fd >= 0 ? start_recorder(&rec, job) : -1;
    pid_t pid = out < 0 ? -1
                        : launch(job->seconds, job->iface, in, out,
                                 registers_fd, preview_fd, channel);
    if (channel >= 0)
        close(channel);
    bool                partial = false;
    struct worker_usage usage   = { 0 };
    const char *        reason  = pid <= 0
        ? "worker_unavailable"
        : supervise(pid, job, in, preview_fd, &partial, &usage);
    if (channel >= 0)
        pthread_join(rec.thread, NULL);
    char *result = reason ? NULL : discovery_read_result(out, -1, NULL);
    struct discovery_registers *registers =
        result ? discovery_read_registers(registers_fd) : NULL;
    if (out >= 0)
        close(out);
    // The child may have committed a snapshot just before a failed exit.
    if (job->seconds && !result)
        take_snapshot(job, in, preview_fd);
    if (preview_fd >= 0)
        close(preview_fd);
    if (registers_fd >= 0)
        close(registers_fd);
    off_t position = job->seconds ? -1 : lseek(in, 0, SEEK_CUR);
    close(in);
    if (!reason && !result)
        reason = "worker_output_failed";

    pthread_mutex_lock(&lock);
    job->usage   = usage;
    job->elapsed = now_ms() - job->started;
    // Once sealed or stopped, clients that are behind receive the latest
    // full view. Retain no backlog for a finished or failed job.
    for (size_t i = 0; i < DISCOVERY_DELTA_HISTORY; ++i) {
        free(job->changes[i].body);
        job->changes[i] = (struct change) { 0 };
    }
    if (result)
        replace_result(job, result, true, registers);
    if (position > 0 && (size_t) position <= job->file.total)
        job->processed = (size_t) position;
    if (result && !job->seconds && !cancel && !partial)
        job->processed = job->file.total;
    if (result && (!registers || registers->header.partial))
        partial = true;
    job->reusable = !job->seconds && !cancel && !reason && !partial;
    if (job->persistent && job->registers &&
        job->registers->header.evicted > job->pages * DISCOVERY_BATCH)
        job->reusable = false;
    job->reason = reason;
    job->state  = cancel ? "cancelled"
                        : reason ? "failed" : partial ? "partial" : "completed";
    finish_job(job);
    pthread_mutex_unlock(&lock);
    return NULL;
}

void discovery_open(void)
{
    pthread_mutex_lock(&lock);
    if (!initialized) {
        pthread_condattr_t attr;
        if (!pthread_condattr_init(&attr)) {
            initialized = !pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) &&
                !pthread_cond_init(&idle, &attr);
            pthread_condattr_destroy(&attr);
        }
    }
    if (initialized && !accepting) {
        restore_jobs();
        accepting = true;
    }
    pthread_mutex_unlock(&lock);
}

bool discovery_ready(void)
{
    pthread_mutex_lock(&lock);
    bool ready = accepting;
    pthread_mutex_unlock(&lock);
    return ready;
}

bool discovery_storage_ready(void)
{
    pthread_mutex_lock(&lock);
    bool ready = storage_dir >= 0;
    pthread_mutex_unlock(&lock);
    return ready;
}

void discovery_close(void)
{
    pthread_mutex_lock(&lock);
    accepting = false;
    closing   = busy && !cancel;
    cancel    = true;
    if (busy)
        pthread_cond_broadcast(&idle);
    while (busy)
        pthread_cond_wait(&idle, &lock);
    if (storage_dir >= 0)
        close(storage_dir);
    storage_dir = -1;
    for (size_t i = 0; i < HISTORY; ++i) {
        free(history[i].result);
        free(history[i].registers);
        history[i] = (struct job) { 0 };
    }
    pthread_mutex_unlock(&lock);
}

static bool expired(const struct job *job)
{
    return job->saved_at && !(busy && job->id == latest) &&
        time(NULL) - job->saved_at >= DISCOVERY_RETENTION_S;
}

static struct job *lookup(json_int_t id)
{
    if (id <= 0)
        return NULL;
    struct job *job = history + id % HISTORY;
    return job->id == id && !expired(job) ? job : NULL;
}

// Called with lock held. On failure the caller still owns the input.
static int schedule(struct job next)
{
    if (latest >= 9007199254740991LL)
        return EIO;
    pthread_t      thread;
    pthread_attr_t attr;
    if (pthread_attr_init(&attr))
        return EIO;
    struct job *job = history + (latest + 1) % HISTORY;
    struct job  old = *job;
    *job            = next;
    job->started    = now_ms();
    job->id         = ++latest;
    cancel          = false;
    closing         = false;
    busy            = true;
    int rc = pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED) ||
        pthread_create(&thread, &attr, run, job);
    pthread_attr_destroy(&attr);
    if (rc) {
        busy = false;
        *job = old;
        latest--;
        return EIO;
    }
    free(old.result);
    free(old.registers);
    return 0;
}

int discovery_start(int duration, const char *iface, const void *input,
                    size_t length, json_int_t *id)
{
    if (duration < 0 || duration > DISCOVERY_MAX_SECONDS ||
        (duration &&
         (input || length || !iface || !*iface ||
          strlen(iface) >= IF_NAMESIZE)) ||
        (!duration && (!input || !length || length > DISCOVERY_IMPORT_MAX)))
        return EINVAL;
    struct job next = { .seconds    = duration,
                        .state      = "running",
                        .file.total = length,
                        .received   = length };
    if (duration)
        memcpy(next.iface, iface, strlen(iface) + 1);
    int rc = EBUSY;
    pthread_mutex_lock(&lock);
    if (!accepting || busy)
        goto done;
    rc = EIO;
    next.input_fd =
        anonymous_file(duration ? "discovery-snapshot" : "discovery-input");
    if (next.input_fd < 0)
        goto done;
    if (length &&
        (discovery_digest(input, length, next.digest) ||
         pwrite(next.input_fd, input, length, 0) != (ssize_t) length)) {
        close(next.input_fd);
        goto done;
    }
    rc = schedule(next);
    if (rc)
        close(next.input_fd);
    else
        *id = latest;
done:
    pthread_mutex_unlock(&lock);
    return rc;
}

static void progress_of(const struct job *job, struct discovery_progress *out)
{
    out->session  = job->id;
    out->received = job->received;
    out->next_seq = job->next_seq;
}

int discovery_import_start(const struct discovery_import *request,
                           struct discovery_progress *    progress)
{
    if (!request->total || request->total > DISCOVERY_FILE_MAX ||
        !request->filename[0] ||
        !memchr(request->filename, 0, sizeof(request->filename)) ||
        !memchr(request->network, 0, sizeof(request->network)) ||
        !memchr(request->request_id, 0, sizeof(request->request_id)))
        return EINVAL;
    int rc = EBUSY;
    pthread_mutex_lock(&lock);
    if (!accepting)
        goto done;
    // A retried start can resume a pending transfer even if the response
    // to its most recent chunk was lost. Failed attempts can be retried.
    for (size_t i = 0; request->request_id[0] && i < HISTORY; i++) {
        struct job *job = &history[i];
        if (expired(job) || !job->chunked ||
            strcmp(job->file.request_id, request->request_id))
            continue;
        bool active = busy && latest == job->id && !cancel && !job->reason;
        bool reused =
            job->result_session != job->id && lookup(job->result_session);
        if (!active && !job->reusable && !reused)
            continue;
        if (job->file.total != request->total ||
            strcmp(job->file.filename, request->filename) ||
            strcmp(job->file.network, request->network)) {
            rc = EEXIST;
            goto done;
        }
        progress_of(job, progress);
        rc = 0;
        goto done;
    }
    if (busy)
        goto done;
    struct job next = {
        .state = "uploading", .chunked = true, .file = *request, .input_fd = -1
    };
    rc = discovery_upload_open(request->total, &next.stage);
    if (rc)
        goto done;
    next.expires         = now_ms() + DISCOVERY_UPLOAD_IDLE_MS;
    next.upload_deadline = now_ms() + DISCOVERY_UPLOAD_LIFETIME_MS;
    rc                   = schedule(next);
    if (rc)
        discovery_upload_free(next.stage);
    else
        progress_of(lookup(latest), progress);
done:
    pthread_mutex_unlock(&lock);
    return rc;
}

static int writable_upload(struct job *job)
{
    if (!job || !job->chunked)
        return ENOENT;
    if (!busy || job->id != latest || !job->stage || cancel || job->reason ||
        job->result_session || !accepting)
        return ECANCELED;
    if (job->writing)
        return EBUSY;
    if (now_ms() >= job->expires || now_ms() >= job->upload_deadline) {
        job->reason = "upload_timeout";
        pthread_cond_broadcast(&idle);
        return ECANCELED;
    }
    return 0;
}

int discovery_import_chunk(json_int_t id, size_t seq, const char *data,
                           size_t length, struct discovery_progress *progress)
{
    pthread_mutex_lock(&lock);
    struct job *job = lookup(id);
    int         rc  = writable_upload(job);
    if (rc)
        goto done;
    progress_of(job, progress);
    bool replay = job->next_seq && seq == job->next_seq - 1;
    if (seq != job->next_seq && !replay) {
        rc = ERANGE;
        goto done;
    }
    job->writing = true;
    pthread_mutex_unlock(&lock);
    size_t written = 0;
    rc = discovery_upload_append(job->stage, job->received, data, length,
                                 replay, &written);
    pthread_mutex_lock(&lock);
    job->writing = false;
    if (cancel)
        rc = ECANCELED;
    else if (rc == EIO || rc == ENOSPC)
        job->reason =
            rc == ENOSPC ? "insufficient_storage" : "upload_write_failed";
    else if (!rc && written) {
        job->received += written;
        job->next_seq++;
        job->expires = now_ms() + DISCOVERY_UPLOAD_IDLE_MS;
        progress_of(job, progress);
    }
    pthread_cond_broadcast(&idle);
done:
    pthread_mutex_unlock(&lock);
    return rc;
}

int discovery_import_finish(json_int_t id, json_int_t *session)
{
    pthread_mutex_lock(&lock);
    struct job *job = lookup(id);
    int         rc;
    if (job && job->result_session) {
        *session = job->result_session;
        rc       = lookup(*session) ? 0 : ENOENT;
        goto done;
    }
    rc = writable_upload(job);
    if (rc)
        goto done;
    if (job->received != job->file.total) {
        rc = ENODATA;
        goto done;
    }
    job->input_fd = discovery_upload_finish(job->stage, job->digest);
    if (job->input_fd < 0) {
        job->reason = "upload_digest_failed";
        rc          = EIO;
    } else {
        job->result_session = id;
        for (size_t i = 0; i < HISTORY; i++) {
            struct job *prior = &history[i];
            if (prior->reusable && !expired(prior) &&
                prior->file.total == job->file.total &&
                !strcmp(prior->file.network, job->file.network) &&
                !memcmp(prior->digest, job->digest, sizeof(job->digest))) {
                job->result_session = prior->id;
                break;
            }
        }
        *session   = job->result_session;
        job->state = *session == id ? "running" : "reused";
    }
    pthread_cond_broadcast(&idle);
    // A duplicate has no worker. Release the slot before acknowledging it.
    while (!rc && *session != id && busy && latest == id)
        pthread_cond_wait(&idle, &lock);
done:
    pthread_mutex_unlock(&lock);
    return rc;
}

static int file_fields(json_t *row, const struct job *job)
{
    if (json_object_set_new(row, "total_bytes",
                            json_integer(job->file.total)) ||
        json_object_set_new(row, "received_bytes",
                            json_integer(job->received)) ||
        json_object_set_new(row, "processed_bytes",
                            json_integer(job->processed)))
        return -1;
    if (!job->chunked)
        return 0;
    if (json_object_set_new(row, "next_seq", json_integer(job->next_seq)) ||
        json_object_set_new(row, "filename", json_string(job->file.filename)) ||
        json_object_set_new(row, "network", json_string(job->file.network)))
        return -1;
    if (!job->result_session)
        return 0;
    json_t *id = lookup(job->result_session) ? json_integer(job->result_session)
                                             : json_null();
    return json_object_set_new(row, "result_session", id);
}

// A terminal state also tells the client that a new task can be submitted.
// Keep all views in sync until the supervisor releases the slot.
static const char *visible_state(const struct job *job)
{
    return job->sealing ? (cancel ? "stopping" : "running") : job->state;
}

json_t *discovery_sessions(json_int_t stop_id)
{
    pthread_mutex_lock(&lock);
    json_t *doc = json_pack("{s:[]}", "sessions");
    for (int i = 0; doc && i < HISTORY && latest > i; i++) {
        struct job *job = history + (latest - i) % HISTORY;
        if (!job->id || expired(job) || (stop_id && stop_id != job->id))
            continue;
        if (stop_id && !i && busy && !job->sealing &&
            (!job->result_session || job->result_session == job->id)) {
            cancel     = true;
            job->state = "stopping";
            pthread_cond_broadcast(&idle);
        }
        json_t *row = json_pack(
            "{s:I,s:s,s:s,s:s?,s:b,s:I,s:b,s:I}", "session", job->id, "source",
            job->seconds ? "live" : "file", "state", visible_state(job),
            "reason", job->sealing ? NULL : job->reason, "has_result",
            job->result != NULL, "revision", job->revision, "final",
            job->final && !job->sealing, "published_at", job->published_at);
        uint64_t evicted = job->registers ? job->registers->header.evicted : 0;
        uint64_t pages   = (evicted + DISCOVERY_BATCH - 1) / DISCOVERY_BATCH;
        uint64_t lost    = pages > DISCOVERY_ARCHIVE_PAGES
            ? (pages - DISCOVERY_ARCHIVE_PAGES) * DISCOVERY_BATCH
            : 0;
        if (row &&
            (json_object_set_new(row, "restored",
                                 json_boolean(job->restored)) ||
             json_object_set_new(row, "saved_revision",
                                 job->saved_at
                                     ? json_integer(job->saved_revision)
                                     : json_null()) ||
             json_object_set_new(
                 row, "storage_error",
                 json_boolean(job->save_error ||
                              (job->persistent && job->pages < pages &&
                               !(busy && job->id == latest)))) ||
             json_object_set_new(
                 row, "archive_samples",
                 json_integer(job->pages >= pages ? evicted - lost : 0)) ||
             json_object_set_new(row, "archive_available",
                                 json_boolean(job->registers &&
                                              job->persistent &&
                                              job->pages >= pages)))) {
            json_decref(row);
            row = NULL;
        }
        if (row && job->seconds &&
            (json_object_set_new(row, "duration", json_integer(job->seconds)) ||
             json_object_set_new(row, "elapsed_ms",
                                 json_integer(busy && job->id == latest
                                                  ? now_ms() - job->started
                                                  : job->elapsed)))) {
            json_decref(row);
            row = NULL;
        }
        if (row && job->registers &&
            (json_object_set_new(row, "register_count",
                                 json_integer(job->registers->header.count)) ||
             json_object_set_new(
                 row, "register_dropped_samples",
                 json_integer(job->registers->header.dropped_samples)) ||
             json_object_set_new(
                 row, "history_samples",
                 json_integer(job->registers->header.samples)) ||
             json_object_set_new(
                 row, "history_evicted",
                 json_integer(job->registers->header.evicted)))) {
            json_decref(row);
            row = NULL;
        }
        if (row && !job->sealing && job->usage.recorded &&
            json_object_set_new(row, "worker_usage",
                                json_pack("{s:I,s:I}", "cpu_us",
                                          job->usage.cpu_us, "peak_rss_kib",
                                          job->usage.peak_rss_kib))) {
            json_decref(row);
            row = NULL;
        }
        if (row && !job->seconds && file_fields(row, job)) {
            json_decref(row);
            row = NULL;
        }
        if (!row ||
            json_array_append_new(json_object_get(doc, "sessions"), row)) {
            json_decref(doc);
            doc = NULL;
        }
    }
    pthread_mutex_unlock(&lock);
    return doc;
}

// Only fixed state names and integers are emitted here. The gateway never
// parses the worker's inventory tree, including on repeated REST queries.
// File results stay byte-compatible with the offline inventory command.
static char *copy_result(const struct job *job, json_int_t after)
{
    if (!job->seconds)
        return strdup(job->result);
    const char *data = job->result;
    const char *mode = "";
    json_int_t  rev = job->revision, published = job->published_at;
    if (after >= 0) {
        const struct change *item =
            &job->changes[after % DISCOVERY_DELTA_HISTORY];
        if (after == rev) {
            data = "{}";
            mode = ",\"mode\":\"unchanged\"";
        } else if (after && item->body && item->base == after) {
            data      = item->body;
            rev       = after + 1;
            published = item->published_at;
            mode      = ",\"mode\":\"delta\"";
        } else
            mode = ",\"mode\":\"reset\"";
    }
    char   header[DISCOVERY_META_MAX];
    int    n    = snprintf(header, sizeof(header),
                     "{\"session\":%" JSON_INTEGER_FORMAT ",\"state\":\"%s\","
                     "\"revision\":%" JSON_INTEGER_FORMAT ",\"final\":%s,"
                     "\"published_at\":%" JSON_INTEGER_FORMAT "%s%s",
                     job->id, visible_state(job), rev,
                     job->final && !job->sealing ? "true" : "false", published,
                     mode, data[1] == '}' ? "" : ",");
    size_t size = strlen(data);
    if (n < 0 || (size_t) n >= sizeof(header) ||
        size > DISCOVERY_OUTPUT_MAX - (size_t) n)
        return NULL;
    char *body = malloc((size_t) n + size);
    if (body) {
        memcpy(body, header, (size_t) n);
        memcpy(body + n, data + 1, size);
    }
    return body;
}

char *discovery_devices(json_int_t id, json_int_t after, int *error)
{
    char *result = NULL;
    pthread_mutex_lock(&lock);
    struct job *job = lookup(id);
    if (!job)
        *error = ENOENT;
    else if (after < -1 || (after >= 0 && !job->seconds))
        *error = EINVAL;
    else if (after > job->revision)
        *error = ERANGE;
    else if (!job->result)
        *error = EBUSY;
    else {
        result = copy_result(job, after);
        *error = result ? 0 : ENOMEM;
    }
    pthread_mutex_unlock(&lock);
    return result;
}

json_t *discovery_query_points(enum discovery_view view, json_t *request,
                               int *error)
{
    struct history_query query   = { 0 };
    bool                 current = view == DISCOVERY_REGISTERS;
    if (!(current ? register_parse(request, &query.filter, false)
                  : history_parse(view, request, &query))) {
        *error = EINVAL;
        return NULL;
    }
    struct register_page *page = current ? malloc(sizeof(*page)) : NULL;
    struct history_view * copy = current ? NULL : malloc(sizeof(*copy));
    if (!page && !copy) {
        *error = ENOMEM;
        return NULL;
    }
    pthread_mutex_lock(&lock);
    int         dir = -1;
    struct job *job = lookup(query.filter.session);
    *error          = 0;
    if (!job)
        *error = ENOENT;
    else if (!job->result)
        *error = EBUSY;
    else if (query.filter.revision && job->revision != query.filter.revision)
        *error = ERANGE;
    else if (!job->registers)
        *error = ENODATA;
    else if (current) {
        page->revision     = job->revision;
        page->published_at = job->published_at;
        page->final        = job->final && !job->sealing;
        page->state        = visible_state(job); // static names only
        page->live         = job->seconds != 0;
        register_select(job->registers, &query.filter, page);
    } else {
        copy->revision                        = job->revision;
        copy->published_at                    = job->published_at;
        copy->final                           = job->final && !job->sealing;
        copy->state                           = visible_state(job);
        copy->live                            = job->seconds != 0;
        const struct discovery_registers *src = job->registers;
        if (query.archive && src->header.evicted) {
            uint64_t pages =
                (src->header.evicted + DISCOVERY_BATCH - 1) / DISCOVERY_BATCH;
            if (!job->persistent || job->pages < pages ||
                (dir = fcntl(storage_dir, F_DUPFD_CLOEXEC, 3)) < 0)
                *error = EIO;
        }
        copy->table.header = src->header;
        memcpy(copy->table.rows, src->rows,
               src->header.count * sizeof(src->rows[0]));
        memcpy(copy->table.history, src->history,
               src->header.samples * sizeof(src->history[0]));
    }
    pthread_mutex_unlock(&lock);
    // Never hold the discovery lock while constructing the JSON response.
    json_t *doc = *error ? NULL
                         : current ? register_render(&query.filter, page)
                                   : history_render(&query, copy, dir, error);
    if (dir >= 0 && *error == EIO) {
        // A live page can be in flight or roll over while a query reads it.
        // Only invalidate an unchanged, sealed session. Keep its hot data.
        pthread_mutex_lock(&lock);
        job = lookup(query.filter.session);
        if (job && job->revision == copy->revision &&
            !(busy && job->id == latest)) {
            job->pages    = 0;
            job->reusable = false;
        }
        pthread_mutex_unlock(&lock);
    }
    if (dir >= 0)
        close(dir);
    if (!doc && !*error)
        *error = ENOMEM;
    free(page);
    free(copy);
    return doc;
}

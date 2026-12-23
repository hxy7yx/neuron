#define _GNU_SOURCE
#include "capture.h"
#include "register_store.h"
#include "result_io.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <net/if.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

static volatile sig_atomic_t stopping;

static void stop(int sig)
{
    (void) sig;
    stopping = 1;
}

static int limit(int resource, rlim_t max)
{
    struct rlimit value;
    if (getrlimit(resource, &value))
        return -1;
    if (value.rlim_cur > max)
        value.rlim_cur = max;
    value.rlim_max = value.rlim_cur;
    return setrlimit(resource, &value);
}

// This process has a single thread. On older libc headers avoid a loop of
// close() syscalls up to the service's (potentially very large) fd limit.
static int close_inherited(int first)
{
#ifdef SYS_close_range
    if (syscall(SYS_close_range, (unsigned) first, ~0U, 0) == 0)
        return 0;
#endif
    DIR *fds = opendir("/proc/self/fd");
    if (!fds)
        return -1;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(fds)) != NULL) {
        int fd = atoi(entry->d_name);
        if (fd >= first && fd != dirfd(fds) && close(fd) != 0)
            break;
    }
    int err = errno;
    closedir(fds);
    return err;
}

static int isolate(int seconds, bool indexed, bool archived)
{
    int first = archived
        ? DISCOVERY_ARCHIVE_FD + 1
        : indexed ? (seconds ? DISCOVERY_PREVIEW_FD : DISCOVERY_REGISTER_FD) + 1
                  : STDERR_FILENO + 1;
    if (archived && !seconds)
        close(DISCOVERY_PREVIEW_FD);
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        setpriority(PRIO_PROCESS, 0, 19) || close_inherited(first) ||
        limit(RLIMIT_CORE, 0) || limit(RLIMIT_NOFILE, 32) ||
        limit(RLIMIT_CPU, discovery_cpu_seconds(seconds)) ||
        limit(RLIMIT_FSIZE, DISCOVERY_OUTPUT_MAX))
        return -1;
#ifndef __SANITIZE_ADDRESS__
    if (limit(RLIMIT_AS, 96 * 1024 * 1024))
        return -1;
#endif
    return 0;
}

static int drop_caps(void)
{
    struct __user_cap_header_struct header = {
        .version = _LINUX_CAPABILITY_VERSION_3
    };
    struct __user_cap_data_struct caps[2] = { 0 };
    return syscall(SYS_capset, &header, caps);
}

static bool local_tcp_filter(pcap_t *pc)
{
    struct bpf_program filter;
    if (pcap_compile(pc, &filter, "ip and tcp", 1, PCAP_NETMASK_UNKNOWN))
        return false;
    int rc = pcap_setfilter(pc, &filter);
    pcap_freecode(&filter);
    return rc == 0;
}

static pcap_t *open_interface(char *error, enum discovery_output *output)
{
    const char *name = getenv(DISCOVERY_INTERFACE);
    if (!name || !if_nametoindex(name))
        return NULL;
    bool    local = !strcmp(name, "lo");
    pcap_t *pc    = pcap_create(name, error);
    if (!pc)
        return NULL;
    if (pcap_set_snaplen(pc, 65535) || pcap_set_timeout(pc, 50) ||
        pcap_set_buffer_size(pc, 1024 * 1024) || pcap_set_promisc(pc, !local) ||
        pcap_activate(pc) < 0 || pcap_setnonblock(pc, 1, error) ||
        pcap_get_selectable_fd(pc) < 0 || (local && !local_tcp_filter(pc))) {
        pcap_close(pc);
        return NULL;
    }
    if (local)
        *output = DISCOVERY_LOCAL_INVENTORY;
    return pc;
}

static struct discovery_publisher publisher;

static bool publish(const json_t *doc)
{
    // Drops only this preview if an earlier one has not yet been collected.
    return discovery_send_snapshot(STDIN_FILENO, doc, &publisher);
}

// One invocation per job. The parent uses stdin for file input or, only with
// live jobs, as the preview slot. stdout always holds the final inventory.
// Supervised jobs use separate files for sealed and live registers.
int main(int argc, char **argv)
{
    bool archived = argc == 3 && !strcmp(argv[2], DISCOVERY_ARCHIVE_ARG);
    bool indexed =
        archived || (argc == 3 && !strcmp(argv[2], DISCOVERY_REGISTER_ARG));
    bool snapshots = argc == 3 && !strcmp(argv[2], DISCOVERY_SNAPSHOT_ARG);
    if (argc != 2 && !snapshots && !indexed)
        return WORKER_LIMITS;
    char *end;
    long  seconds = strtol(argv[1], &end, 10);
    snapshots     = snapshots || (indexed && seconds);
    if (*end || end == argv[1] || seconds < 0 ||
        seconds > DISCOVERY_MAX_SECONDS ||
        isolate((int) seconds, indexed, archived) ||
        (indexed && fcntl(DISCOVERY_REGISTER_FD, F_GET_SEALS) < 0) ||
        (indexed && seconds && fcntl(DISCOVERY_PREVIEW_FD, F_GET_SEALS) < 0) ||
        (snapshots && (!seconds || fcntl(STDIN_FILENO, F_GET_SEALS) < 0)))
        return WORKER_LIMITS;
    signal(SIGTERM, stop);
    if (archived)
        signal(SIGPIPE, SIG_IGN);
    enum discovery_output output = DISCOVERY_INVENTORY;
    char                  err[PCAP_ERRBUF_SIZE];
    pcap_t *              pc = seconds ? open_interface(err, &output) : NULL;
    if (drop_caps()) {
        if (pc)
            pcap_close(pc);
        return WORKER_LIMITS;
    }
    if (!seconds)
        pc = pcap_fopen_offline(stdin, err);
    if (!pc)
        return seconds ? WORKER_INTERFACE : WORKER_FORMAT;
    struct register_store *store = indexed ? calloc(1, sizeof(*store)) : NULL;
    if (store) {
        store->live = seconds != 0;
        if (archived)
            store->archive_fd = DISCOVERY_ARCHIVE_FD;
        publisher.registers_fd = DISCOVERY_PREVIEW_FD;
        publisher.registers    = &store->snapshot;
    }
    json_t *doc    = NULL;
    int     status = discovery_collect(pc, output, seconds, &stopping,
                                   snapshots ? publish : NULL, store, &doc);
    json_decref(publisher.previous);
    pcap_close(pc);
    // A missing register view must not discard a valid inventory.
    if (doc && store)
        discovery_write_registers(DISCOVERY_REGISTER_FD,
                                  json_is_true(json_object_get(doc, "partial")),
                                  &store->snapshot);
    free(store);
    if (doc && (json_dumpf(doc, stdout, JSON_COMPACT) || fflush(stdout)))
        status = WORKER_OUTPUT;
    json_decref(doc);
    return status;
}

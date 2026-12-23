#ifndef NEU_DISCOVERY_WORKER_H
#define NEU_DISCOVERY_WORKER_H

#define DISCOVERY_DEFAULT_SECONDS (8 * 60 * 60)
#define DISCOVERY_MAX_SECONDS (7 * 24 * 60 * 60)
#define DISCOVERY_SHORT_SECONDS 60
#define DISCOVERY_HEARTBEAT_MS 1000
#define DISCOVERY_STALL_MS 5000
#define DISCOVERY_CPU_BURST 5
#define DISCOVERY_CPU_PERCENT 5
#define DISCOVERY_DELTA_MAX (64 * 1024)
#define DISCOVERY_DELTA_HISTORY 8
#define DISCOVERY_SNAPSHOT_MS 500
#define DISCOVERY_SNAPSHOT_MAX_MS 2000
#define DISCOVERY_SNAPSHOT_ARG "--snapshots"
#define DISCOVERY_OUTPUT_MAX (384 * 1024)
#define DISCOVERY_IMPORT_MAX (1024 * 1024)
#define DISCOVERY_INTERFACE "NEURON_DISCOVERY_INTERFACE"
#define DISCOVERY_WORKER "neuron-discovery-worker"

// Keep the existing lifetime limit for imports and short observations. Long
// jobs also have a replenishing budget enforced outside the parser process.
static inline int discovery_cpu_seconds(int seconds)
{
    return DISCOVERY_CPU_BURST +
        (seconds > DISCOVERY_SHORT_SECONDS
             ? (seconds * DISCOVERY_CPU_PERCENT + 99) / 100
             : 0);
}

enum discovery_exit {
    WORKER_LIMITS = 10,
    WORKER_INTERFACE,
    WORKER_FORMAT,
    WORKER_INPUT,
    WORKER_OUTPUT,
    WORKER_LOSS
};
#endif

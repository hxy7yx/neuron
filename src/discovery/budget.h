#ifndef NEU_DISCOVERY_BUDGET_H
#define NEU_DISCOVERY_BUDGET_H

#include "worker.h"
#include <stdbool.h>
#include <stdint.h>

// Measured outside the worker using its process CPU clock. An idle worker
// cannot bank an entire shift's allowance for a later burst.
struct discovery_budget {
    int64_t last_ms, cpu_us, credit_us;
};

static inline struct discovery_budget discovery_budget_start(int64_t now)
{
    return (struct discovery_budget) { .last_ms = now,
                                       .credit_us =
                                           DISCOVERY_CPU_BURST * 1000000 };
}

static inline bool discovery_budget_charge(struct discovery_budget *b,
                                           int64_t now, int64_t cpu_us)
{
    if (now < b->last_ms || cpu_us < b->cpu_us)
        return false;
    b->credit_us +=
        (now - b->last_ms) * DISCOVERY_CPU_PERCENT * 10 - (cpu_us - b->cpu_us);
    if (b->credit_us > DISCOVERY_CPU_BURST * 1000000)
        b->credit_us = DISCOVERY_CPU_BURST * 1000000;
    b->last_ms = now;
    b->cpu_us  = cpu_us;
    return b->credit_us >= 0;
}

#endif

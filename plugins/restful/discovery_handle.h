#ifndef NEU_DISCOVERY_HANDLE_H
#define NEU_DISCOVERY_HANDLE_H

#include "discovery/registers.h"
#include "discovery_chunk.h"
#include "handle.h"

void handle_discovery_capabilities(nng_aio *aio);
void handle_discovery_start(nng_aio *aio);
void handle_discovery_stop(nng_aio *aio);
void handle_discovery_import(nng_aio *aio);
void handle_discovery_import_start(nng_aio *aio);
void handle_discovery_import_chunk(nng_aio *aio);
void handle_discovery_import_finish(nng_aio *aio);
void handle_discovery_sessions(nng_aio *aio);
void handle_discovery_devices(nng_aio *aio);
void handle_discovery_registers(nng_aio *aio);
void handle_discovery_snapshot(nng_aio *aio);
void handle_discovery_changes(nng_aio *aio);
void handle_discovery_match(nng_aio *aio);

#define DISCOVERY_ROUTES(ROUTE)                               \
    ROUTE("capabilities", capabilities, 4096)                 \
    ROUTE("capture/start", start, 4096)                       \
    ROUTE("capture/stop", stop, 4096)                         \
    ROUTE("import", import, DISCOVERY_IMPORT_MAX)             \
    ROUTE("import/start", import_start, 4096)                 \
    ROUTE("import/chunk", import_chunk, DISCOVERY_CHUNK_BODY) \
    ROUTE("import/finish", import_finish, 4096)               \
    ROUTE("import/cancel", stop, 4096)                        \
    ROUTE("sessions", sessions, 4096)                         \
    ROUTE("devices", devices, 4096)                           \
    ROUTE("registers", registers, 4096)                       \
    ROUTE("snapshot", snapshot, 4096)                         \
    ROUTE("changes", changes, 4096)                           \
    ROUTE("match", match, DISCOVERY_MATCH_BODY)
#endif

#include "protocol.h"

#define REGISTER(symbol, label) { label, &symbol },
const struct discovery_protocol discovery_protocols[] = { DISCOVERY_PROTOCOLS(
    REGISTER) };
#undef REGISTER
const size_t discovery_protocol_count =
    sizeof(discovery_protocols) / sizeof(discovery_protocols[0]);

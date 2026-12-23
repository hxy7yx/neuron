#ifndef NEU_DISCOVERY_INTERFACES_H
#define NEU_DISCOVERY_INTERFACES_H

#include <jansson.h>
#include <net/if.h>
#include <stdbool.h>

// A fixed administrator-provided interface takes precedence, including an
// explicitly empty value (offline only). Automatic mode is opt-in.
bool    discovery_auto_interfaces(void);
json_t *discovery_interfaces(void);
bool discovery_select_interface(const json_t *choices, const json_t *selected,
                                char out[IF_NAMESIZE]);
#endif

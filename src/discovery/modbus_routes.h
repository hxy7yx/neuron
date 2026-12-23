#ifndef NEU_DISCOVERY_MODBUS_ROUTES_H
#define NEU_DISCOVERY_MODBUS_ROUTES_H

#include <jansson.h>

// Owned list of preferred interfaces. Hints never grant access to an interface.
json_t *discovery_modbus_routes(void);

#endif

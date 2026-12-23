#include "interfaces.h"
#include "worker.h"
#include <ifaddrs.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)          \
    do {                     \
        if (!(cond))         \
            return __LINE__; \
    } while (0)
int main(void)
{
    unsetenv(DISCOVERY_INTERFACE);
    unsetenv("NEURON_DISCOVERY_AUTO");
    CHECK(!discovery_auto_interfaces());
    setenv("NEURON_DISCOVERY_AUTO", "1", 1);
    CHECK(discovery_auto_interfaces());
    json_t *live = discovery_interfaces();
    CHECK(json_is_array(live));
    struct ifaddrs *devices = NULL;
    CHECK(!getifaddrs(&devices));
    bool expected_local = false;
    for (const struct ifaddrs *it = devices; it; it = it->ifa_next) {
        const unsigned active = IFF_LOOPBACK | IFF_UP | IFF_RUNNING;
        if (it->ifa_addr && it->ifa_addr->sa_family == AF_PACKET &&
            !strcmp(it->ifa_name, "lo") && (it->ifa_flags & active) == active)
            expected_local = true;
    }
    freeifaddrs(devices);
    json_t *local = json_string("lo");
    char    name[IF_NAMESIZE];
    CHECK(discovery_select_interface(live, local, name) == expected_local);
    json_decref(live);
    setenv(DISCOVERY_INTERFACE, "", 1);
    CHECK(!discovery_auto_interfaces());
    setenv(DISCOVERY_INTERFACE, "factory0", 1);
    CHECK(!discovery_auto_interfaces());
    char    output[IF_NAMESIZE];
    json_t *options = discovery_interfaces();
    CHECK(!discovery_select_interface(options, local, output));
    json_decref(local);
    CHECK(!discovery_select_interface(options, NULL, output));
    json_array_append_new(options, json_string("plc0"));
    CHECK(discovery_select_interface(options, NULL, output));
    CHECK(!strcmp(output, "plc0"));
    json_array_append_new(options, json_string("plc1"));
    CHECK(!discovery_select_interface(options, NULL, output));
    CHECK(!discovery_select_interface(options, json_null(), output));
    json_t *unknown = json_string("other");
    CHECK(!discovery_select_interface(options, unknown, output));
    json_decref(unknown);
    json_t *chosen = json_string("plc1");
    CHECK(discovery_select_interface(options, chosen, output));
    CHECK(!strcmp(output, "plc1"));
    json_array_remove(options, 1);
    CHECK(!discovery_select_interface(options, chosen, output));
    json_decref(chosen);
    json_decref(options);
    return 0;
}

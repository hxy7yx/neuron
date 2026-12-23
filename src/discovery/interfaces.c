#include "interfaces.h"
#include "worker.h"
#include <ifaddrs.h>
#include <net/if_arp.h>
#include <netpacket/packet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

bool discovery_auto_interfaces(void)
{
    const char *mode = getenv("NEURON_DISCOVERY_AUTO");
    return !getenv(DISCOVERY_INTERFACE) && mode && !strcmp(mode, "1");
}

static bool eligible(const struct ifaddrs *it)
{
    const unsigned flags = IFF_UP | IFF_RUNNING;
    if (!it->ifa_addr || it->ifa_addr->sa_family != AF_PACKET ||
        (it->ifa_flags & flags) != flags)
        return false;
    const struct sockaddr_ll *link = (const struct sockaddr_ll *) it->ifa_addr;
    if (it->ifa_flags & IFF_LOOPBACK)
        return link->sll_hatype == ARPHRD_LOOPBACK && it->ifa_name &&
            !strcmp(it->ifa_name, "lo");
    if (link->sll_hatype != ARPHRD_ETHER)
        return false;
    // Skip common container links. Site-specific or wireless links need an
    // explicit administrator pin instead of automatic selection.
    const char *n = it->ifa_name;
    if (!n || !*n || strlen(n) >= IF_NAMESIZE ||
        n[strspn(n,
                 "0123456789abcdefghijklmnopqrstuvwxyz"
                 "ABCDEFGHIJKLMNOPQRSTUVWXYZ_.-")] ||
        !strncmp(n, "docker", 6) || !strncmp(n, "veth", 4) ||
        !strncmp(n, "virbr", 5) || !strncmp(n, "br-", 3) ||
        !strncmp(n, "cni", 3) || !strncmp(n, "wl", 2))
        return false;
    char path[64];
    snprintf(path, sizeof(path), "/sys/class/net/%s/wireless", n);
    return access(path, F_OK) != 0;
}

json_t *discovery_interfaces(void)
{
    json_t *        list    = json_array();
    struct ifaddrs *devices = NULL;
    if (!list || !discovery_auto_interfaces() || getifaddrs(&devices))
        return list;
    for (const struct ifaddrs *it = devices; it; it = it->ifa_next) {
        if (!eligible(it))
            continue;
        // Do not infer a unique choice from a truncated inventory.
        if (json_array_size(list) >= 128 ||
            json_array_append_new(list, json_string(it->ifa_name))) {
            json_array_clear(list);
            break;
        }
    }
    freeifaddrs(devices);
    return list;
}

bool discovery_select_interface(const json_t *choices, const json_t *selected,
                                char out[IF_NAMESIZE])
{
    // The API never forwards a client-supplied name to the worker. Use
    // only the matching entry in this request's fresh server-side list.
    if (!selected && json_array_size(choices) != 1)
        return false;
    for (size_t i = 0; i < json_array_size(choices); ++i) {
        const json_t *item = json_array_get(choices, i);
        if (selected && !json_equal(item, selected))
            continue;
        size_t len = json_string_length(item);
        if (!len || len >= IF_NAMESIZE)
            return false;
        memcpy(out, json_string_value(item), len + 1);
        return true;
    }
    return false;
}

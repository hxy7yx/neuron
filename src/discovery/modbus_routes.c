#include "modbus_routes.h"
#include "define.h"
#include "persist/persist.h"

#include <arpa/inet.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// RTM_GETROUTE resolves even a non-127 address assigned to this host to lo.
// This queries the local kernel only, with no network probes or DNS lookup.
static bool route_name(struct in_addr addr, uint16_t port,
                       char name[IF_NAMESIZE])
{
    struct {
        struct nlmsghdr header;
        struct rtmsg    route;
        struct rtattr   dst;
        struct in_addr  ip;
        struct rtattr   protocol;
        uint8_t         tcp, pad[3];
        struct rtattr   dport;
        uint16_t        port, reserved;
    } query = {
        .header = { .nlmsg_len   = sizeof(query),
                    .nlmsg_type  = RTM_GETROUTE,
                    .nlmsg_flags = NLM_F_REQUEST,
                    .nlmsg_seq   = 1 },
        .route  = { .rtm_family = AF_INET, .rtm_dst_len = 32 },
        .dst    = { .rta_len = RTA_LENGTH(sizeof(addr)), .rta_type = RTA_DST },
        .ip     = addr,
        .protocol = { .rta_len = RTA_LENGTH(1), .rta_type = RTA_IP_PROTO },
        .tcp      = IPPROTO_TCP,
        .dport = { .rta_len = RTA_LENGTH(sizeof(port)), .rta_type = RTA_DPORT },
        .port  = htons(port),
    };
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,
                    NETLINK_ROUTE);
    if (fd < 0)
        return false;
    struct sockaddr_nl kernel   = { .nl_family = AF_NETLINK };
    struct sockaddr_nl from     = { 0 };
    socklen_t          from_len = sizeof(from);
    union {
        struct nlmsghdr header;
        uint8_t         bytes[4096];
    } reply;
    ssize_t n = -1;
    if (sendto(fd, &query, sizeof(query), 0, (struct sockaddr *) &kernel,
               sizeof(kernel)) == sizeof(query))
        n = recvfrom(fd, &reply, sizeof(reply), MSG_TRUNC,
                     (struct sockaddr *) &from, &from_len);
    close(fd);

    struct nlmsghdr *h = &reply.header;
    if (n < 0 || n > (ssize_t) sizeof(reply) || from_len != sizeof(from) ||
        from.nl_pid != 0 || !NLMSG_OK(h, n) || h->nlmsg_seq != 1 ||
        h->nlmsg_type != RTM_NEWROUTE ||
        h->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg)))
        return false;
    const struct rtmsg *route = NLMSG_DATA(h);
    if (route->rtm_family != AF_INET ||
        (route->rtm_type != RTN_UNICAST && route->rtm_type != RTN_LOCAL))
        return false;
    int len = RTM_PAYLOAD(h);
    for (struct rtattr *a = RTM_RTA(route); RTA_OK(a, len);
         a                = RTA_NEXT(a, len)) {
        if (a->rta_type != RTA_OIF || RTA_PAYLOAD(a) != sizeof(uint32_t))
            continue;
        uint32_t index;
        memcpy(&index, RTA_DATA(a), sizeof(index));
        return if_indextoname(index, name) != NULL;
    }
    return false;
}

static void append_route(json_t *list, json_t *host, json_t *port)
{
    const char *   ip = json_string_value(host);
    json_int_t     p  = json_integer_value(port);
    struct in_addr addr;
    char           name[IF_NAMESIZE];
    if (!ip || p < 1 || p > UINT16_MAX ||
        strlen(ip) != json_string_length(host) ||
        inet_pton(AF_INET, ip, &addr) != 1 || addr.s_addr == INADDR_ANY ||
        !route_name(addr, (uint16_t) p, name))
        return;
    for (size_t i = 0; i < json_array_size(list); ++i)
        if (!strcmp(json_string_value(json_array_get(list, i)), name))
            return;
    json_array_append_new(list, json_string(name));
}

// Use the persister's canonical database path. Do not share its busy timeout,
// transaction or mutex while reading settings or resolving routes.
static sqlite3 *open_reader(void)
{
    sqlite3 *main = neu_persister_get_db();
    if (!main)
        return NULL;
    sqlite3_mutex *lock = sqlite3_db_mutex(main);
    if (!lock || sqlite3_mutex_try(lock) != SQLITE_OK)
        return NULL;
    const char *path = sqlite3_db_filename(main, "main");
    char *      copy = path && *path ? strdup(path) : NULL;
    sqlite3_mutex_leave(lock);
    if (!copy)
        return NULL;
    sqlite3 *db = NULL;
    int      rc = sqlite3_open_v2(copy, &db,
                             SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX |
                                 SQLITE_OPEN_NOFOLLOW,
                             NULL);
    free(copy);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return NULL;
    }
    sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, NULL);
    sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 65536);
    return db;
}

static int query_budget(void *data)
{
    unsigned *remaining = data;
    return --*remaining == 0;
}

json_t *discovery_modbus_routes(void)
{
    json_t *list = json_array();
    if (!list)
        return NULL;
    sqlite3 *db = open_reader();
    if (!db)
        return list;
    const char *sql =
        "SELECT s.setting FROM nodes n JOIN settings s ON n.name=s.node_name "
        "WHERE n.type=?1 AND n.state=?2 AND n.plugin_name IN ('Modbus "
        "TCP','modbus-tcp') "
        "AND length(CAST(s.setting AS BLOB)) <= 8192 LIMIT 32";
    unsigned remaining = 100;
    sqlite3_progress_handler(db, 1000, query_budget, &remaining);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK &&
        sqlite3_bind_int(stmt, 1, NEU_NA_TYPE_DRIVER) == SQLITE_OK &&
        sqlite3_bind_int(stmt, 2, NEU_NODE_RUNNING_STATE_RUNNING) ==
            SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW && json_array_size(list) < 32) {
            const char *s = (const char *) sqlite3_column_text(stmt, 0);
            if (!s)
                continue;
            json_t *doc    = json_loadb(s, sqlite3_column_bytes(stmt, 0),
                                     JSON_REJECT_DUPLICATES, NULL);
            json_t *params = json_object_get(doc, "params");
            json_t *mode   = json_object_get(params, "connection_mode");
            if (json_is_integer(mode) && json_integer_value(mode) == 0) {
                append_route(list, json_object_get(params, "host"),
                             json_object_get(params, "port"));
                if (json_array_size(list) < 32)
                    append_route(list, json_object_get(params, "backup_host"),
                                 json_object_get(params, "backup_port"));
            }
            json_decref(doc);
        }
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return list;
}

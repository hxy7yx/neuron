// Offline integration harness. Run the real child through the session layer
// and answer a list of queries using the same code as the REST handler.
#include "session.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int exercise(json_t *queries, bool persistent)
{
    static char bytes[DISCOVERY_IMPORT_MAX];
    size_t      n  = fread(bytes, 1, sizeof(bytes), stdin);
    json_int_t  id = 0;
    if (ferror(stdin) || (n && discovery_start(0, NULL, bytes, n, &id)) ||
        (!persistent && id != 1))
        return 1;
    for (int i = 0; n && i < 500; ++i) {
        json_t *doc  = discovery_sessions(0);
        json_t *row  = json_array_get(json_object_get(doc, "sessions"), 0);
        bool    done = json_is_true(json_object_get(row, "final")) &&
            strcmp(json_string_value(json_object_get(row, "state")), "running");
        const char *reason = json_string_value(json_object_get(row, "reason"));
        if (reason)
            fprintf(stderr, "worker: %s\n", reason);
        bool error = !row || reason;
        json_decref(doc);
        if (error)
            return 1;
        if (done)
            break;
        usleep(10000);
    }
    if (persistent) {
        json_t *sessions = discovery_sessions(0);
        int     rc       = json_dumpf(sessions, stdout, JSON_COMPACT);
        json_decref(sessions);
        if (rc || putchar('\n') == EOF)
            return 1;
    }
    size_t  i;
    json_t *query;
    json_array_foreach(queries, i, query)
    {
        int         error = 0;
        const char *op    = json_string_value(json_object_get(query, "op"));
        enum discovery_view view = !op ? DISCOVERY_REGISTERS
                                       : !strcmp(op, "snapshot")
                ? DISCOVERY_SNAPSHOT
                : !strcmp(op, "changes") ? DISCOVERY_CHANGES : DISCOVERY_MATCH;
        json_object_del(query, "op");
        json_t *result = discovery_query_points(view, query, &error);
        if (!result)
            result = json_pack("{s:i}", "error", error);
        int rc = json_dumpf(result, stdout, JSON_COMPACT);
        json_decref(result);
        if (rc || putchar('\n') == EOF)
            return 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    bool persistent = argc == 3 && !strcmp(argv[2], "--storage");
    if (!persistent && argc != 2)
        return 1;
    if (!persistent)
        setenv("NEURON_DISCOVERY_STORAGE", "off", 1);
    json_t *queries = json_loads(argv[1], JSON_REJECT_DUPLICATES, NULL);
    discovery_open();
    int status = !json_is_array(queries) || exercise(queries, persistent);
    discovery_close();
    json_decref(queries);
    return status;
}

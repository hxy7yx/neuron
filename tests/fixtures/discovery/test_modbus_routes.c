#include "modbus_routes.h"
#include "persist/persist.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(cond)                                                 \
    do {                                                            \
        if (!(cond)) {                                              \
            fprintf(stderr, "failed at %d: %s\n", __LINE__, #cond); \
            return __LINE__;                                        \
        }                                                           \
    } while (0)

static sqlite3 *db;

sqlite3 *neu_persister_get_db(void)
{
    return db;
}

static int expect_routes(const char *expected)
{
    json_t *routes = discovery_modbus_routes();
    json_t *want   = json_loads(expected, 0, NULL);
    int     match  = routes && want && json_equal(routes, want);
    json_decref(routes);
    json_decref(want);
    return match;
}

static int sql(const char *text)
{
    return sqlite3_exec(db, text, NULL, NULL, NULL) == SQLITE_OK;
}

int main(void)
{
    char path[] = "/tmp/neu-discovery-routes.XXXXXX";
    int  fd     = mkstemp(path);
    CHECK(fd >= 0);
    close(fd);

    CHECK(expect_routes("[]"));
    CHECK(sqlite3_open_v2(path, &db,
                          SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX,
                          NULL) == SQLITE_OK);
    CHECK(expect_routes("[]"));
    CHECK(sql("CREATE TABLE nodes(name TEXT PRIMARY KEY, type INTEGER, state "
              "INTEGER, plugin_name TEXT);"
              "CREATE TABLE settings(node_name TEXT UNIQUE, setting TEXT);"
              "INSERT INTO nodes VALUES ('client',1,4,'Modbus "
              "TCP'),('other',1,3,'Other'),('app',2,3,'Modbus TCP');"
              "INSERT INTO settings SELECT name, "
              "'{\"params\":{\"connection_mode\":0,\"host\":\"127.0.0.1\","
              "\"port\":60502,\"secret\":\"private\"}}' FROM nodes;"));
    CHECK(expect_routes("[]"));
    CHECK(sql("UPDATE nodes SET state=3 WHERE name='client'"));
    CHECK(expect_routes("[\"lo\"]"));
    CHECK(sql("BEGIN EXCLUSIVE"));
    CHECK(expect_routes("[]"));
    CHECK(sql("COMMIT"));

    CHECK(sql("INSERT INTO nodes VALUES ('second',1,3,'modbus-tcp');"
              "INSERT INTO settings SELECT 'second',setting FROM settings "
              "WHERE node_name='client'"));
    CHECK(expect_routes("[\"lo\"]"));
    CHECK(sql("UPDATE nodes SET state=4 WHERE name='client'"));
    CHECK(expect_routes("[\"lo\"]"));

    const char *invalid[] = {
        "invalid",
        "{\"params\":{\"connection_mode\":1,\"host\":\"127.0.0.1\",\"port\":"
        "502}}",
        "{\"params\":{\"connection_mode\":0,\"host\":\"127.0.0.1\",\"port\":0}"
        "}",
        "{\"params\":{\"connection_mode\":0,\"host\":\"127.0.0.1\",\"port\":"
        "65536}}",
        "{\"params\":{\"connection_mode\":0,\"host\":\"localhost\",\"port\":"
        "502}}",
        "{\"params\":{\"host\":\"127.0.0.1\",\"port\":502}}",
        "{\"params\":{\"connection_mode\":0,\"host\":\"0.0.0.0\",\"port\":502}"
        "}",
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        char *update = sqlite3_mprintf(
            "UPDATE settings SET setting=%Q WHERE node_name='second'",
            invalid[i]);
        CHECK(update && sql(update));
        sqlite3_free(update);
        CHECK(expect_routes("[]"));
    }
    CHECK(sqlite3_close(db) == SQLITE_OK);
    CHECK(unlink(path) == 0);
    return 0;
}

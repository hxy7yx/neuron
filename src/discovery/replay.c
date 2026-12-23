#include "capture.h"
#include <string.h>

int main(int argc, char **argv)
{
    bool inventory = argc == 3 && !strcmp(argv[1], "--inventory");
    if (!inventory && argc != 2) {
        fprintf(stderr, "Usage: %s [--inventory] FILE.pcap[ng]\n", argv[0]);
        return 2;
    }
    char    errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *pc = pcap_open_offline(argv[argc - 1], errbuf);
    if (!pc) {
        fprintf(stderr, "%s\n", errbuf);
        return 1;
    }
    json_t *doc = NULL;
    int     status =
        discovery_collect(pc, inventory ? DISCOVERY_INVENTORY : DISCOVERY_READS,
                          0, NULL, NULL, NULL, &doc);
    pcap_close(pc);
    int ok = doc && json_dumpf(doc, stdout, JSON_INDENT(2)) == 0 &&
        putchar('\n') != EOF && !fflush(stdout);
    if (!ok)
        fprintf(stderr, "%s\n",
                status == WORKER_FORMAT
                    ? "expected Ethernet capture"
                    : status == WORKER_INPUT ? "no usable capture data"
                                             : "cannot emit JSON");
    json_decref(doc);
    return ok ? 0 : 1;
}

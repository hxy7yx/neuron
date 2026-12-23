#ifndef NEU_DISCOVERY_UPLOAD_H
#define NEU_DISCOVERY_UPLOAD_H

#include <stddef.h>
#include <stdint.h>

#define DISCOVERY_FILE_MAX (200 * 1024 * 1024)
#define DISCOVERY_CHUNK_MAX (512 * 1024)
#define DISCOVERY_BASE64_MAX (4 * ((DISCOVERY_CHUNK_MAX + 2) / 3))
#define DISCOVERY_TMPDIR "NEURON_DISCOVERY_TMPDIR"
#define DISCOVERY_SHA256_SIZE 32
#ifndef DISCOVERY_UPLOAD_IDLE_MS
#define DISCOVERY_UPLOAD_IDLE_MS 60000
#endif
#define DISCOVERY_UPLOAD_LIFETIME_MS (30 * 60 * 1000)

struct discovery_upload;

// Staging owns an unnamed disk file. Only a successful finish transfers its
// descriptor to the worker supervisor. No client-supplied path is opened.
int  discovery_upload_open(size_t total, struct discovery_upload **out);
int  discovery_upload_append(struct discovery_upload *stage, size_t offset,
                             const char *encoded, size_t length, int replay,
                             size_t *written);
int  discovery_upload_finish(struct discovery_upload *stage, uint8_t *hash);
void discovery_upload_free(struct discovery_upload *stage);
int  discovery_digest(const void *data, size_t length, uint8_t *hash);

#endif

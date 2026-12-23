#define _GNU_SOURCE
#include "upload.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <openssl/evp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/vfs.h>
#include <unistd.h>

struct discovery_upload {
    int         fd;
    size_t      total;
    EVP_MD_CTX *digest;
    size_t      last_size;
};

int discovery_digest(const void *data, size_t length, uint8_t *hash)
{
    return EVP_Digest(data, length, hash, NULL, EVP_sha256(), NULL) == 1 ? 0
                                                                         : EIO;
}

static int room(int fd, size_t remaining)
{
    struct statfs fs;
    if (fstatfs(fd, &fs) || fs.f_bsize <= 0 || fs.f_type == TMPFS_MAGIC ||
        fs.f_type == RAMFS_MAGIC)
        return EIO;
    // Leave space for the gateway even when another process allocates blocks
    // after start. This is a preflight check, not a filesystem reservation.
    size_t bytes = remaining + 16 * 1024 * 1024;
    return fs.f_bavail < (bytes - 1) / fs.f_bsize + 1 ? ENOSPC : 0;
}

static int storage_error(void)
{
    return errno == ENOSPC || errno == EDQUOT ? ENOSPC : EIO;
}

int discovery_upload_open(size_t total, struct discovery_upload **out)
{
    struct rlimit limit;
    if (!total || total > DISCOVERY_FILE_MAX)
        return EINVAL;
    if (getrlimit(RLIMIT_FSIZE, &limit) || total > limit.rlim_cur)
        return EFBIG;
    const char *dir = getenv(DISCOVERY_TMPDIR);
    int         fd  = open(dir && *dir ? dir : "persistence",
                  O_TMPFILE | O_RDWR | O_CLOEXEC | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0)
        return storage_error();
    if (fd <= STDERR_FILENO) {
        int copy = fcntl(fd, F_DUPFD_CLOEXEC, 3);
        close(fd);
        if (copy < 0)
            return EIO;
        fd = copy;
    }
    int rc = room(fd, total);
    if (rc) {
        close(fd);
        return rc;
    }
    struct discovery_upload *stage = calloc(1, sizeof(*stage));
    if (!stage) {
        close(fd);
        return ENOMEM;
    }
    stage->fd     = fd;
    stage->total  = total;
    stage->digest = EVP_MD_CTX_new();
    if (!stage->digest ||
        EVP_DigestInit_ex(stage->digest, EVP_sha256(), NULL) != 1) {
        discovery_upload_free(stage);
        return EIO;
    }
    *out = stage;
    return 0;
}

// EVP_DecodeBlock accepts some whitespace and emits bytes for '=' padding.
// Require canonical base64, including unused bits in the final quartet.
static int decode(const char *src, size_t n, uint8_t **data, size_t *size)
{
    if (!src || !n || n > DISCOVERY_BASE64_MAX || n % 4)
        return EINVAL;
    size_t pad = (src[n - 1] == '=') + (src[n - 2] == '=');
    size_t raw = n / 4 * 3;
    if (raw - pad > DISCOVERY_CHUNK_MAX || memchr(src, '=', n - pad))
        return EINVAL;
    uint8_t *bytes = malloc(raw);
    if (!bytes)
        return ENOMEM;
    if (EVP_DecodeBlock(bytes, (const unsigned char *) src, (int) n) !=
            (int) raw ||
        (pad && bytes[raw - 1]) || (pad == 2 && bytes[raw - 2])) {
        free(bytes);
        return EINVAL;
    }
    *data = bytes;
    *size = raw - pad;
    return 0;
}

// Only retries need a comparison. Read back the last committed range in
// small pieces instead of computing a second SHA-256 for every normal chunk.
static int compare_last(struct discovery_upload *stage, size_t offset,
                        const uint8_t *bytes, size_t size)
{
    if (size != stage->last_size || size > offset)
        return EEXIST;
    for (size_t done = 0; done < size;) {
        uint8_t buf[4096];
        size_t  n   = size - done;
        ssize_t got = pread(stage->fd, buf, n < sizeof(buf) ? n : sizeof(buf),
                            offset - size + done);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
            return EIO;
        if (memcmp(buf, bytes + done, (size_t) got))
            return EEXIST;
        done += (size_t) got;
    }
    return 0;
}

int discovery_upload_append(struct discovery_upload *stage, size_t offset,
                            const char *encoded, size_t length, int replay,
                            size_t *written)
{
    uint8_t *bytes;
    size_t   size;
    int      rc = decode(encoded, length, &bytes, &size);
    if (rc)
        return rc;
    *written = 0;
    if (replay)
        rc = compare_last(stage, offset, bytes, size);
    else if (offset > stage->total || size > stage->total - offset)
        rc = EINVAL;
    else if (!(rc = room(stage->fd, stage->total - offset))) {
        size_t done = 0;
        while (done < size) {
            ssize_t n =
                pwrite(stage->fd, bytes + done, size - done, offset + done);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0) {
                rc = n < 0 ? storage_error() : EIO;
                break;
            }
            done += (size_t) n;
        }
        if (!rc && EVP_DigestUpdate(stage->digest, bytes, size) != 1)
            rc = EIO;
        if (!rc) {
            stage->last_size = size;
            *written         = size;
        }
    }
    free(bytes);
    return rc;
}

int discovery_upload_finish(struct discovery_upload *stage, uint8_t *hash)
{
    if (EVP_DigestFinal_ex(stage->digest, hash, NULL) != 1)
        return -1;
    int fd    = stage->fd;
    stage->fd = -1;
    return fd;
}

void discovery_upload_free(struct discovery_upload *stage)
{
    if (!stage)
        return;
    if (stage->fd >= 0)
        close(stage->fd);
    EVP_MD_CTX_free(stage->digest);
    free(stage);
}

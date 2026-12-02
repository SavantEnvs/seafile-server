/* Content-defined chunking of uploaded file bytes (common/cdc/cdc.c, rabin-checksum.c), the path
 * index_blocks takes for every file uploaded through /upload-api/. The input is written to an
 * in-memory file and chunked with scaled-down block sizes; blocks are hashed, not stored. */
#define _GNU_SOURCE
#include "fuzz_common.h"
#include "cdc/cdc.h"
#include <sys/mman.h>
#include <unistd.h>

static int write_block_stub (const char *repo_id, int version, CDCDescriptor *chunk,
                             struct SeafileCrypt *crypt, uint8_t *checksum, gboolean write_data)
{
    SHA1 ((unsigned char *)chunk->block_buf, chunk->len, checksum);
    return 0;
}

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
    static int inited = 0;
    fuzz_init_once ();
    if (!inited) {
        cdc_init ();
        inited = 1;
    }
    int fd = memfd_create ("cdc", 0);
    if (fd < 0)
        return 0;
    if (size && write (fd, data, size) != (ssize_t)size) {
        close (fd);
        return 0;
    }
    lseek (fd, 0, SEEK_SET);
    CDCFileDescriptor cdc;
    memset (&cdc, 0, sizeof (cdc));
    /* Scaled-down block sizes so fuzzer-sized inputs cross block boundaries (the server's own are
     * 256K/1M/4M). file_chunk_cdc's buffer logic requires block_max_sz >= block_min_sz + READ_SIZE
     * (4096), as the defaults satisfy; these do too. */
    cdc.block_min_sz = 64;
    cdc.block_sz = 512;
    cdc.block_max_sz = 8192;
    cdc.write_block = write_block_stub;
    cdc.version = 1;
    memcpy (cdc.repo_id, "b1e5a0c2-6b5a-4d0e-9f3a-0c2d4e6f8a10", 37);
    gint64 indexed = 0;
    file_chunk_cdc (fd, &cdc, NULL, TRUE, &indexed);
    free (cdc.blk_sha1s);
    close (fd);
    return 0;
}

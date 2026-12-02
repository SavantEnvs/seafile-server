/* Commit objects (JSON) as read from the object store and from clients in PUT /repo/<id>/commit. */
#include "fuzz_common.h"
#include "commit-mgr.h"

#define COMMIT_ID "0123456789abcdef0123456789abcdef01234567"

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
    fuzz_init_once ();
    /* seaf_commit_from_data reads data[len-1] when len == 0 (a 1-byte heap underread). Its HTTP
     * caller never passes an empty object: put_commit_cb (server/http-server.c) answers 400 when
     * the body length is 0. The same underread exists in load_commit (common/commit-mgr.c), a
     * static copy of this parser, on a zero-length commit file in the object store; that is
     * reported as an upstream finding rather than left to stop every fuzz run on the empty
     * input. */
    if (size == 0)
        return -1;
    char *buf = g_malloc (size + 1);
    memcpy (buf, data, size);
    buf[size] = 0;
    SeafCommit *c = seaf_commit_from_data (COMMIT_ID, buf, size);
    if (c)
        seaf_commit_unref (c);
    g_free (buf);
    return 0;
}

/* fs objects (dirs/files) as seaf-server reads them from the object store and from clients in
 * POST /repo/<id>/recv-fs: v0 binary, or v1 zlib-compressed JSON.
 *
 * Input byte 0 is a flag byte, the rest is the object:
 *   bit 0  is_json (v1 object)
 *   bit 1  which deserializer: seaf_fs_object_from_data (dispatches files and dirs) or, for v1,
 *          seaf_dir_from_data
 *   bit 2  for v1, pass the payload as already-compressed bytes (exercises seaf_decompress's
 *          failure paths). When clear (the default), the harness zlib-compresses the payload
 *          first, as the client does when it writes a v1 object, so the fuzzer drives the JSON
 *          parsers (seaf_dir_from_json_object, seafile_from_json_object, fs_object_from_json)
 *          directly instead of having to produce a valid deflate stream through uninstrumented
 *          zlib. */
#include "fuzz_common.h"
#include "fs-mgr.h"

#define OBJ_ID "0123456789abcdef0123456789abcdef01234567"

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
    fuzz_init_once ();
    if (size < 1)
        return 0;
    gboolean is_json = data[0] & 1;
    int which = (data[0] >> 1) & 1;
    int precompressed = (data[0] >> 2) & 1;
    int len = (int)(size - 1);
    uint8_t *buf = g_malloc (len + 1);
    memcpy (buf, data + 1, len);

    if (is_json && !precompressed) {
        guint8 *z = NULL;
        int zlen = 0;
        if (seaf_compress (buf, len, &z, &zlen) < 0) {
            g_free (buf);
            return 0;
        }
        g_free (buf);
        buf = z;
        len = zlen;
    }

    seaf_metadata_type_from_data (OBJ_ID, buf, len, is_json);
    /* v0 objects go through seaf_fs_object_from_data (the type-dispatching reader
     * seaf_fs_manager_get_object/verify_object use). Calling seaf_dir_from_data on v0 data directly
     * overreads any object shorter than 4 bytes (seaf_dir_from_v0_data reads the type word before
     * checking len; reached via seaf_fs_manager_get_seafdir on a truncated v0 object), which any
     * 1-byte input hits and which would stop every run at once. */
    if (which == 0 || !is_json) {
        SeafFSObject *o = seaf_fs_object_from_data (OBJ_ID, buf, len, is_json);
        seaf_fs_object_free (o);
    } else {
        SeafDir *d = seaf_dir_from_data (OBJ_ID, buf, len, is_json);
        seaf_dir_free (d);
    }
    g_free (buf);
    return 0;
}

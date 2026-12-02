/* Known-answer functional tests for the seafile-server code the fuzz targets exercise, linked
 * against the normal-flags (unsanitized) build of seaf-server's objects. Each check asserts a
 * concrete value, so a neutered (no-op / exit(0)) program fails. Prints "PASS <name>" /
 * "FAIL <name>" per check and "SUMMARY <passed> <failed>". */
#include "fuzz_common.h"
#include "fs-mgr.h"
#include "commit-mgr.h"
#include "seafile-crypt.h"
#include "seaf-utils.h"
#include "cdc/cdc.h"
#include <stdio.h>
#include <unistd.h>

static int passed, failed;
#define CHECK(name, cond) do { if (cond) { passed++; printf ("PASS %s\n", name); } \
                               else { failed++; printf ("FAIL %s\n", name); } } while (0)

#define ID40 "0123456789abcdef0123456789abcdef01234567"
#define BLK1 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
/* PBKDF2-HMAC-SHA256("password", seafile salt da9045c306c7cc26, 1000 iterations), checked with Python hashlib. */
#define DERIVED_V2 "1aac6e1074ae12be476702ae19ad5f609a3653e07b8ce31d643ca83899bf3fdb"
#define BLK2 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

static int compress_str (const char *s, guint8 **out, int *outlen)
{
    return seaf_compress ((guint8 *)s, (int)strlen (s), out, outlen);
}

static void test_zlib (void)
{
    const char *msg = "hello seafile hello seafile hello seafile";
    guint8 *c = NULL, *d = NULL; int cl = 0, dl = 0;
    int ok = compress_str (msg, &c, &cl) == 0 && seaf_decompress (c, cl, &d, &dl) == 0;
    CHECK ("zlib_roundtrip", ok && dl == (int)strlen (msg) && memcmp (d, msg, dl) == 0);
    guint8 junk[] = "not zlib data";
    guint8 *j = NULL; int jl = 0;
    CHECK ("zlib_reject_garbage", seaf_decompress (junk, sizeof (junk), &j, &jl) != 0);
    g_free (c); g_free (d); g_free (j);
}

static void test_dir (void)
{
    const char *json =
        "{\"dirents\":[{\"id\":\"" BLK1 "\",\"mode\":33188,\"modifier\":\"u@example.com\","
        "\"mtime\":1700000000,\"name\":\"a.txt\",\"size\":5},"
        "{\"id\":\"" BLK2 "\",\"mode\":16384,\"mtime\":1700000001,\"name\":\"sub\"}],"
        "\"type\":3,\"version\":1}";
    guint8 *c = NULL; int cl = 0;
    compress_str (json, &c, &cl);
    SeafDir *d = seaf_dir_from_data (ID40, c, cl, TRUE);
    int ok = d && g_list_length (d->entries) == 2;
    if (ok) {
        SeafDirent *e0 = d->entries->data, *e1 = d->entries->next->data;
        ok = strcmp (e0->name, "a.txt") == 0 && e0->size == 5 && e0->mtime == 1700000000 &&
             strcmp (e0->modifier, "u@example.com") == 0 && strcmp (e1->name, "sub") == 0 &&
             S_ISDIR (e1->mode) && strcmp (d->dir_id, ID40) == 0;
    }
    CHECK ("fs_dir_v1_json", ok);
    CHECK ("fs_metadata_type_dir",
           seaf_metadata_type_from_data (ID40, c, cl, TRUE) == SEAF_METADATA_TYPE_DIR);
    seaf_dir_free (d);
    g_free (c);

    guint8 bad[] = "\x78\x9c garbage";
    CHECK ("fs_dir_reject_garbage", seaf_dir_from_data (ID40, bad, sizeof (bad), TRUE) == NULL);
}

static void test_file (void)
{
    const char *json = "{\"block_ids\":[\"" BLK1 "\",\"" BLK2 "\"],\"size\":12345,"
                       "\"type\":1,\"version\":1}";
    guint8 *c = NULL; int cl = 0;
    compress_str (json, &c, &cl);
    SeafFSObject *o = seaf_fs_object_from_data (ID40, c, cl, TRUE);
    int ok = o && o->type == SEAF_METADATA_TYPE_FILE;
    if (ok) {
        Seafile *f = (Seafile *)o;
        ok = f->file_size == 12345 && f->n_blocks == 2 && strcmp (f->blk_sha1s[1], BLK2) == 0;
    }
    CHECK ("fs_file_v1_json", ok);
    seaf_fs_object_free (o);
    g_free (c);
}

static void test_commit (void)
{
    const char *json =
        "{\"commit_id\":\"" ID40 "\",\"root_id\":\"" BLK1 "\",\"repo_id\":"
        "\"b1e5a0c2-6b5a-4d0e-9f3a-0c2d4e6f8a10\",\"creator_name\":\"u@example.com\","
        "\"creator\":\"0000000000000000000000000000000000000000\",\"description\":\"Added a.txt\","
        "\"ctime\":1700000000,\"parent_id\":\"" BLK2 "\",\"second_parent_id\":null,"
        "\"repo_name\":\"lib\",\"repo_desc\":\"\",\"repo_category\":null,\"version\":1}";
    char *buf = g_strdup (json);
    SeafCommit *c = seaf_commit_from_data (ID40, buf, strlen (buf));
    int ok = c && strcmp (c->root_id, BLK1) == 0 && strcmp (c->desc, "Added a.txt") == 0 &&
             c->ctime == 1700000000 && strcmp (c->parent_id, BLK2) == 0 &&
             c->second_parent_id == NULL && strcmp (c->repo_name, "lib") == 0 &&
             strcmp (c->creator_name, "u@example.com") == 0 && c->version == 1;
    CHECK ("commit_json", ok);
    if (c) seaf_commit_unref (c);
    g_free (buf);
    buf = g_strdup ("{\"root_id\": 5");
    c = seaf_commit_from_data (ID40, buf, strlen (buf));
    CHECK ("commit_reject_truncated", c == NULL);
    if (c) seaf_commit_unref (c);
    g_free (buf);
}

static void test_utils (void)
{
    char *p = ccnet_expand_path ("/srv//seafile/./conf/../data");
    CHECK ("expand_path", p && strcmp (p, "/srv/seafile/data") == 0);
    g_free (p);
    p = format_dir_path ("a/b//");
    CHECK ("format_dir_path", p && strcmp (p, "/a/b") == 0);
    g_free (p);
    CHECK ("uuid_valid", is_uuid_valid ("b1e5a0c2-6b5a-4d0e-9f3a-0c2d4e6f8a10") &&
                         !is_uuid_valid ("not-a-uuid"));
    CHECK ("object_id_valid", is_object_id_valid (ID40) && !is_object_id_valid ("xyz"));
    unsigned char raw[20];
    CHECK ("hex_to_rawdata", hex_to_rawdata (ID40, raw, 20) == 0 && raw[0] == 0x01 && raw[19] == 0x67);
    char *name = NULL, *ext = NULL;
    split_filename ("report.final.pdf", &name, &ext);
    CHECK ("split_filename", name && ext && strcmp (name, "report.final") == 0 && strcmp (ext, "pdf") == 0);
    g_free (name); g_free (ext);
}

static void test_crypt (void)
{
    unsigned char key[32], iv[16];
    memset (key, 0x11, sizeof (key));
    memset (iv, 0x22, sizeof (iv));
    SeafileCrypt *crypt = seafile_crypt_new (2, key, iv);
    const char *msg = "secret block content";
    char *enc = NULL, *dec = NULL; int el = 0, dl = 0;
    int ok = seafile_encrypt (&enc, &el, msg, strlen (msg), crypt) == 0 && el % 16 == 0 &&
             seafile_decrypt (&dec, &dl, enc, el, crypt) == 0 &&
             dl == (int)strlen (msg) && memcmp (dec, msg, dl) == 0;
    CHECK ("crypt_roundtrip", ok);
    g_free (enc); g_free (dec); g_free (crypt);

    unsigned char k[32], i[16];
    char magic[65];
    seafile_derive_key ("password", 8, 2, NULL, k, i);
    /* Known answer: v2 key = PBKDF2-SHA256("password", fixed salt, 1000 iters) as seafile defines it. */
    rawdata_to_hex (k, magic, 32);
    CHECK ("derive_key_v2", strcmp (magic, DERIVED_V2) == 0);
}

static int cdc_blocks;
static int count_block (const char *r, int v, CDCDescriptor *c, struct SeafileCrypt *cr,
                        uint8_t *sum, gboolean w)
{
    SHA1 ((unsigned char *)c->block_buf, c->len, sum);
    cdc_blocks++;
    return 0;
}

static void test_cdc (void)
{
    char path[] = "/tmp/seaf-cdc-XXXXXX";
    int fd = mkstemp (path);
    static guint8 data[3 << 20];
    guint32 x = 12345;
    for (size_t k = 0; k < sizeof (data); k++) { x = x * 1103515245 + 12345; data[k] = x >> 16; }
    int ok = fd >= 0 && write (fd, data, sizeof (data)) == (ssize_t)sizeof (data);
    lseek (fd, 0, SEEK_SET);
    cdc_init ();
    CDCFileDescriptor cdc;
    memset (&cdc, 0, sizeof (cdc));
    /* defaults: min 256K, avg 1M, max 4M */
    cdc.write_block = count_block;
    gint64 indexed = 0;
    ok = ok && file_chunk_cdc (fd, &cdc, NULL, TRUE, &indexed) == 0;
    unsigned char whole[20];
    SHA1 (data, sizeof (data), whole);
    CHECK ("cdc_chunks", ok && cdc.file_size == sizeof (data) && cdc.block_nr > 1 &&
                         (int)cdc.block_nr == cdc_blocks && cdc.block_nr <= sizeof (data) / (256 * 1024));
    free (cdc.blk_sha1s);
    close (fd);
    unlink (path);
}

int main (void)
{
    fuzz_init_once ();
    test_zlib ();
    test_dir ();
    test_file ();
    test_commit ();
    test_utils ();
    test_crypt ();
    test_cdc ();
    printf ("SUMMARY %d %d\n", passed, failed);
    fflush (stdout);
    /* Skip atexit handlers: libcrypto's OPENSSL_cleanup crashes at exit in this static mix of
     * seaf-server objects (unrelated to the code under test). */
    _exit (failed ? 1 : 0);
}

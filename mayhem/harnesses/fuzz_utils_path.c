/* lib/utils.c string/path helpers that see client- and config-supplied paths and ids:
 * ccnet_expand_path (the -c/-d/-F CLI and config paths), normalize_utf8_path / get_canonical_path /
 * format_dir_path (paths in API requests), id validators, hex decoding and list parsing. */
#include "fuzz_common.h"
#include "seaf-utils.h"

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
    fuzz_init_once ();
    char *s = g_malloc (size + 1);
    memcpy (s, data, size);
    s[size] = 0;

    char *p = ccnet_expand_path (s);
    g_free (p);
    if (g_utf8_validate (s, -1, NULL)) {
        p = normalize_utf8_path (s);
        g_free (p);
        p = get_canonical_path (s);
        g_free (p);
        p = format_dir_path (s);
        g_free (p);
    }
    is_uuid_valid (s);
    is_object_id_valid (s);
    unsigned char raw[20];
    if (strlen (s) >= 40)
        hex_to_rawdata (s, raw, 20);
    GList *l = string_list_parse_sorted (s, "\t");
    string_list_free (l);
    char *name = NULL, *ext = NULL;
    split_filename (s, &name, &ext);
    g_free (name);
    g_free (ext);

    char *c = g_memdup2 (data, size ? size : 1);
    clean_utf8_data (c, (int)size);
    g_free (c);
    g_free (s);
    return 0;
}

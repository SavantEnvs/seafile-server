/* Encrypted-library crypto (common/seafile-crypt.c, password-hash.c): a client-supplied password
 * and the repo's hex random_key/salt/magic decode into a file key, which then decrypts block data.
 * Layout: byte0 = enc_version selector, then NUL/newline-free fields split on '\n':
 * passwd \n random_key \n salt \n magic \n pwd_hash_params \n <ciphertext...> */
#include "fuzz_common.h"
#include "seafile-crypt.h"
#include "password-hash.h"

#define REPO_ID "b1e5a0c2-6b5a-4d0e-9f3a-0c2d4e6f8a10"

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
    fuzz_init_once ();
    if (size < 1)
        return 0;
    /* enc_version 2..4: the versions seaf-server creates libraries with. Version 1 is the legacy
     * client format whose EVP_BytesToKey KDF runs 2^19 SHA-1 rounds per call (seconds per exec). */
    int enc_version = 2 + data[0] % 3;
    char *s = g_malloc (size);
    memcpy (s, data + 1, size - 1);
    s[size - 1] = 0;
    char **f = g_strsplit (s, "\n", 6);
    int n = g_strv_length (f);
    const char *passwd = n > 0 ? f[0] : "";
    const char *random_key = n > 1 ? f[1] : "";
    const char *salt = n > 2 ? f[2] : "";
    const char *magic = n > 3 ? f[3] : "";
    const char *params = n > 4 ? f[4] : "";
    const char *cipher = n > 5 ? f[5] : "";

    /* Salt is a 64-hex-char string by contract (seafile_generate_repo_salt, enc_version >= 3). */
    const char *repo_salt = strlen (salt) == 64 ? salt : NULL;
    if (enc_version >= 3 && !repo_salt)
        repo_salt = "0000000000000000000000000000000000000000000000000000000000000000";

    seafile_verify_repo_passwd (REPO_ID, passwd, magic, enc_version, repo_salt);

    PwdHashParams hp = {0};
    parse_pwd_hash_params (data[0] & 0x80 ? PWD_HASH_ARGON2ID : PWD_HASH_PDKDF2, params, &hp);
    g_free (hp.algo);
    g_free (hp.params_str);

    unsigned char key[32], iv[16];
    if (strlen (random_key) == 96 &&
        seafile_decrypt_repo_enc_key (enc_version, passwd, random_key, repo_salt, key, iv) == 0) {
        SeafileCrypt *crypt = seafile_crypt_new (enc_version, key, iv);
        char *out = NULL;
        int outlen = 0;
        seafile_decrypt (&out, &outlen, cipher, (int)strlen (cipher), crypt);
        g_free (out);
        g_free (crypt);
    }
    g_strfreev (f);
    g_free (s);
    return 0;
}

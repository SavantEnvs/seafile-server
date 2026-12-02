/* seaf-server's HTTP file server (server/http-server.c, access-file.c, upload-file.c), in process.
 *
 * Once per process the harness does what seaf-server's main() does: it writes a seafile.conf with
 * `[database] type=sqlite` into a fresh scratch dir $TMPDIR/seaf-fuzz-XXXXXX (about 0.7 MB: the
 * two sqlite DBs, ccnet's group/org/user DBs and a one-file object store), runs seafile_session_new / _init / _start
 * (which starts seaf_http_server's evhtp thread on a loopback port), and pre-creates one library
 * owned by fuzz@example.com holding /a.txt, a sync token for it, and web-access tokens for
 * "view" (/a.txt) and "upload" (parent_dir "/").
 *
 * Each input is ONE client connection: the bytes are written to the socket as-is (an HTTP/1.1
 * request, or several pipelined), the write side is shut down, and the response is read until the
 * server closes the connection. evhtp frees the request (running every on_request_fini hook) before
 * it closes the socket, so EOF means the request has been handled. Four placeholders are replaced
 * first, because the ids are random per process and the fuzzer cannot guess them:
 *   {R} repo id   {T} sync token (Seafile-Repo-Token / "Authorization: Token")
 *   {V} web token, op "view", obj /a.txt   {U} web token, op "upload", parent_dir "/"
 *
 * Reset per input, so each result depends only on that input:
 *   - the seafile and ccnet sqlite DBs: restored from an in-memory snapshot taken after setup,
 *     whenever `PRAGMA data_version` shows another connection wrote to them;
 *   - the object store (storage/), httptemp/ and tmpfiles/: every file or dir not present after
 *     setup is removed;
 *   - the two web-access tokens: re-issued if an input consumed them.
 * Kept on purpose: the http server's token/permission/virtual-repo caches. They only memoise
 * lookups against the DB, which is the same pristine DB for every input, so they return what the
 * DB would. Also kept: the glib log handler (silenced once) and the CDC tables (cdc_init once).
 *
 * The scratch dir is removed at exit; a process that crashed leaves it behind, and the next
 * fuzz_http process removes it (its <dir>.lock is no longer flock-held). A setup or environment
 * failure (e.g. disk full) prints "environment/setup failure" and exits 1 without a signal, so it
 * is not reported as a defect in the target. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* nftw, mkostemps */
#endif
#include "fuzz_common.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <sqlite3.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <event.h>

#include "cdc/cdc.h"
#include "fuzz_http_schema.h" /* generated: upstream's scripts/sql/sqlite/ (*.sql) */

#define FUZZ_USER "fuzz@example.com"

static char *g_dir, *g_lock, *g_repo_id, *g_sync_token, *g_view_token, *g_upload_token, *g_file_id;
static int g_port, g_verbose;
static GHashTable *g_pristine; /* paths under the reset dirs that existed after setup */

typedef struct {
    sqlite3 *db;
    const char *path;
    int version;
} FuzzDb;
static FuzzDb g_dbs[2];

static GError *g_err;

static int rm_entry (const char *p, const struct stat *st, int flag, struct FTW *ftw)
{
    (void)st; (void)ftw;
    if (flag == FTW_DP)
        rmdir (p);
    else
        unlink (p);
    return 0;
}

static void rm_rf (const char *path)
{
    nftw (path, rm_entry, 16, FTW_DEPTH | FTW_PHYS);
}

/* Remove this process's scratch dir (atexit, and before an environment-failure exit). */
static void scratch_remove (void)
{
    if (g_dir)
        rm_rf (g_dir);
    if (g_lock)
        unlink (g_lock);
}

/* A setup or environment failure (disk full, no loopback, ...) is not a defect in the target:
 * say what failed and exit(1) without a signal, so it is not triaged as a crash. _exit, because
 * libFuzzer turns an exit() during an input into a "fuzz target exited" report. */
static void die (const char *what)
{
    fprintf (stderr, "fuzz_http: environment/setup failure, not a target bug: %s failed%s%s\n",
             what, g_err ? ": " : "", g_err ? g_err->message : "");
    scratch_remove ();
    _exit (1);
}

/* Another connection may hold the write lock for a moment (seaf-server's own background jobs);
 * wait for it without a clock. */
static int busy_spin (void *arg, int n)
{
    (void)arg; (void)n;
    sched_yield ();
    return 1;
}

static void sql (sqlite3 *db, const char *q)
{
    char *err = NULL;
    if (sqlite3_exec (db, q, NULL, NULL, &err) != SQLITE_OK) {
        fprintf (stderr, "fuzz_http: sql '%.200s': %s\n", q, err ? err : "?");
        die ("sqlite");
    }
}

static int db_version (sqlite3 *db)
{
    sqlite3_stmt *st;
    int v = -1;
    if (sqlite3_prepare_v2 (db, "PRAGMA data_version", -1, &st, NULL) != SQLITE_OK)
        die ("data_version");
    if (sqlite3_step (st) == SQLITE_ROW)
        v = sqlite3_column_int (st, 0);
    sqlite3_finalize (st);
    return v;
}

/* Snapshot <path> into memory (no file on disk) and keep a connection that has it attached as
 * schema "pristine". */
static void db_snapshot (FuzzDb *d, const char *path)
{
    sqlite3_int64 sz = 0;
    unsigned char *img;
    d->path = g_strdup (path);
    if (sqlite3_open (path, &d->db) != SQLITE_OK)
        die ("sqlite3_open");
    sqlite3_busy_handler (d->db, busy_spin, NULL);
    sql (d->db, "BEGIN; SELECT count(*) FROM sqlite_master"); /* one consistent read */
    img = sqlite3_serialize (d->db, "main", &sz, 0);
    sql (d->db, "COMMIT");
    if (!img)
        die ("sqlite3_serialize");
    sql (d->db, "ATTACH ':memory:' AS pristine");
    if (sqlite3_deserialize (d->db, "pristine", img, sz, sz,
                             SQLITE_DESERIALIZE_FREEONCLOSE) !=
        SQLITE_OK)
        die ("sqlite3_deserialize");
    d->version = db_version (d->db);
}

/* Remove the scratch dirs of earlier fuzz_http processes that died without cleaning up (a crash
 * skips atexit): each live process holds an flock on its <dir>.lock, so a lock we can take
 * belongs to a dead process. */
static void sweep_stale (const char *tmp)
{
    DIR *dir = opendir (tmp);
    struct dirent *e;
    if (!dir)
        return;
    while ((e = readdir (dir)) != NULL) {
        size_t n = strlen (e->d_name);
        char *lock, *sdir;
        int fd;
        if (strncmp (e->d_name, "seaf-fuzz-", 10) != 0 || n < 5 ||
            strcmp (e->d_name + n - 5, ".lock") != 0)
            continue;
        lock = g_build_filename (tmp, e->d_name, NULL);
        fd = open (lock, O_RDWR | O_CLOEXEC);
        if (fd >= 0 && flock (fd, LOCK_EX | LOCK_NB) == 0) {
            sdir = g_strndup (lock, strlen (lock) - 5);
            rm_rf (sdir);
            unlink (lock);
            g_free (sdir);
        }
        if (fd >= 0)
            close (fd);
        g_free (lock);
    }
    closedir (dir);
}

static void db_reset (FuzzDb *d)
{
    sqlite3_stmt *st;
    GPtrArray *tables;
    guint i;

    if (db_version (d->db) == d->version)
        return; /* nobody else wrote since the last reset */
    tables = g_ptr_array_new_with_free_func (g_free);
    if (sqlite3_prepare_v2 (d->db,
                            "SELECT name FROM pristine.sqlite_master WHERE type='table'",
                            -1, &st, NULL) != SQLITE_OK)
        die ("list tables");
    while (sqlite3_step (st) == SQLITE_ROW)
        g_ptr_array_add (tables, g_strdup ((const char *)sqlite3_column_text (st, 0)));
    sqlite3_finalize (st);
    sql (d->db, "BEGIN IMMEDIATE");
    for (i = 0; i < tables->len; i++) {
        char *q = sqlite3_mprintf ("DELETE FROM main.%Q; INSERT INTO main.%Q SELECT * FROM pristine.%Q",
                                   (char *)tables->pdata[i], (char *)tables->pdata[i],
                                   (char *)tables->pdata[i]);
        sql (d->db, q);
        sqlite3_free (q);
    }
    sql (d->db, "COMMIT");
    g_ptr_array_free (tables, TRUE);
    d->version = db_version (d->db);
}

/* Walk <path>; record (record=1) or remove anything not recorded (record=0). */
static void tree_walk (const char *path, int record)
{
    DIR *dir = opendir (path);
    struct dirent *e;
    if (!dir)
        return;
    while ((e = readdir (dir)) != NULL) {
        char *p;
        struct stat st;
        if (strcmp (e->d_name, ".") == 0 || strcmp (e->d_name, "..") == 0)
            continue;
        p = g_build_filename (path, e->d_name, NULL);
        if (lstat (p, &st) < 0) {
            g_free (p);
            continue;
        }
        if (record) {
            g_hash_table_add (g_pristine, g_strdup (p));
            if (S_ISDIR (st.st_mode))
                tree_walk (p, 1);
        } else if (S_ISDIR (st.st_mode)) {
            tree_walk (p, 0);
            if (!g_hash_table_contains (g_pristine, p))
                rmdir (p);
        } else if (!g_hash_table_contains (g_pristine, p)) {
            unlink (p);
        }
        g_free (p);
    }
    closedir (dir);
}

static const char *reset_dirs[] = { "storage", "httptemp", "tmpfiles" };

static void store_walk (int record)
{
    for (size_t i = 0; i < sizeof (reset_dirs) / sizeof (reset_dirs[0]); i++) {
        char *p = g_build_filename (g_dir, "seafile", reset_dirs[i], NULL);
        tree_walk (p, record);
        g_free (p);
    }
}

static char *issue_web_token (const char *obj_id, const char *op)
{

    char *t = seaf_web_at_manager_get_access_token (seaf->web_at_mgr, g_repo_id, obj_id, op,
                                                    FUZZ_USER, 0, &g_err);
    if (!t)
        die ("seaf_web_at_manager_get_access_token");
    return t;
}

static void ensure_web_token (char **tok, const char *obj_id, const char *op)
{
    SeafileWebAccess *wa = seaf_web_at_manager_query_access_token (seaf->web_at_mgr, *tok);
    if (wa) {
        g_object_unref (wa);
        return;
    }
    g_free (*tok);
    *tok = issue_web_token (obj_id, op);
}

/* Create <path> from upstream's shipped sqlite schema, as a deployment's setup does. */
static void db_create (const char *path, const char *schema)
{
    sqlite3 *db;
    if (sqlite3_open (path, &db) != SQLITE_OK)
        die ("sqlite3_open (schema)");
    sql (db, schema);
    sqlite3_close (db);
}

static int pick_port (void)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl (INADDR_LOOPBACK) };
    socklen_t l = sizeof (a);
    int s = socket (AF_INET, SOCK_STREAM, 0);
    if (s < 0 || bind (s, (struct sockaddr *)&a, sizeof (a)) < 0 ||
        getsockname (s, (struct sockaddr *)&a, &l) < 0)
        die ("pick_port");
    close (s);
    return ntohs (a.sin_port);
}

static int connect_server (void)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons (g_port),
                             .sin_addr.s_addr = htonl (INADDR_LOOPBACK) };
    int s = socket (AF_INET, SOCK_STREAM, 0);
    if (s < 0)
        die ("socket");
    if (connect (s, (struct sockaddr *)&a, sizeof (a)) < 0) {
        close (s);
        return -1;
    }
    return s;
}

static void write_file (const char *path, const char *data)
{
    if (!g_file_set_contents (path, data, -1, NULL))
        die (path);
}

int LLVMFuzzerInitialize (int *argc, char ***argv)
{
    const char *tmp = getenv ("TMPDIR");
    char *conf, *seaf_dir, *ccnet_dir, *path;
    GError **perr = &g_err;
    SeafRepo *repo;
    guint32 mode = 0;
    int s;
    (void)argc; (void)argv;

    fuzz_init_once ();
    g_verbose = getenv ("SEAF_FUZZ_VERBOSE") != NULL;
    if (g_verbose)
        g_log_set_default_handler (g_log_default_handler, NULL);
    signal (SIGPIPE, SIG_IGN);
    if (!tmp || !*tmp)
        tmp = "/tmp";
    sweep_stale (tmp);
    /* <tmp>/seaf-fuzz-XXXXXX.lock, held (flock) for the life of the process, then the dir
     * <tmp>/seaf-fuzz-XXXXXX next to it; both are removed at exit. */
    g_lock = g_build_filename (tmp, "seaf-fuzz-XXXXXX.lock", NULL);
    s = mkostemps (g_lock, 5, O_CLOEXEC);
    if (s < 0) {
        g_free (g_lock);
        g_lock = NULL;
        die ("mkstemp (scratch lock)");
    }
    if (flock (s, LOCK_EX) < 0)
        die ("flock (scratch lock)");
    g_dir = g_strndup (g_lock, strlen (g_lock) - 5);
    if (mkdir (g_dir, 0700) < 0) {
        g_free (g_dir);
        g_dir = NULL;
        die ("mkdir (scratch dir)");
    }
    atexit (scratch_remove);
    seaf_dir = g_build_filename (g_dir, "seafile", NULL);
    ccnet_dir = g_build_filename (g_dir, "ccnet", NULL);
    g_mkdir_with_parents (seaf_dir, 0700);
    g_mkdir_with_parents (ccnet_dir, 0700);
    path = g_build_filename (seaf_dir, "seafile.db", NULL);
    db_create (path, FUZZ_SEAFILE_SQL);
    g_free (path);
    path = g_build_filename (ccnet_dir, "ccnet.db", NULL);
    db_create (path, FUZZ_CCNET_SQL);
    g_free (path);
    g_port = pick_port ();
    conf = g_strdup_printf ("[database]\ntype = sqlite\ncreate_tables = true\n\n"
                            "[fileserver]\nhost = 127.0.0.1\nport = %d\nworker_threads = 1\n"
                            "web_token_expire_time = 100000000\n"
                            "http_temp_scan_interval = 100000000\n", g_port);
    path = g_build_filename (seaf_dir, "seafile.conf", NULL);
    write_file (path, conf);
    g_free (path);
    g_free (conf);
    g_setenv ("JWT_PRIVATE_KEY", "fuzz-jwt-private-key", TRUE);

    cdc_init ();
    event_init ();
    seaf = seafile_session_new (NULL, seaf_dir, ccnet_dir);
    if (!seaf)
        die ("seafile_session_new");
    if (seafile_session_init (seaf) < 0)
        die ("seafile_session_init");
    if (seafile_session_start (seaf) < 0)
        die ("seafile_session_start");

    g_repo_id = seaf_repo_manager_create_new_repo (seaf->repo_mgr, "fuzz", "fuzz library",
                                                   FUZZ_USER, NULL, 0, NULL, NULL, perr);
    if (!g_repo_id)
        die ("seaf_repo_manager_create_new_repo");
    path = g_build_filename (g_dir, "a.txt", NULL);
    write_file (path, "hello seafile\n");
    if (seaf_repo_manager_post_file (seaf->repo_mgr, g_repo_id, path, "/", "a.txt",
                                     FUZZ_USER, perr) < 0)
        die ("seaf_repo_manager_post_file");
    unlink (path);
    g_free (path);
    repo = seaf_repo_manager_get_repo (seaf->repo_mgr, g_repo_id);
    if (!repo)
        die ("seaf_repo_manager_get_repo");
    g_file_id = seaf_fs_manager_path_to_obj_id (seaf->fs_mgr, repo->store_id, repo->version,
                                                repo->root_id, "/a.txt", &mode, perr);
    seaf_repo_unref (repo);
    if (!g_file_id)
        die ("seaf_fs_manager_path_to_obj_id");
    g_sync_token = seaf_repo_manager_generate_repo_token (seaf->repo_mgr, g_repo_id, FUZZ_USER,
                                                          perr);
    if (!g_sync_token)
        die ("seaf_repo_manager_generate_repo_token");
    g_view_token = issue_web_token (g_file_id, "view");
    g_upload_token = issue_web_token ("{\"parent_dir\":\"/\"}", "upload");

    /* Wait for the evhtp thread to listen, and let it settle one request. */
    while ((s = connect_server ()) < 0)
        sched_yield ();
    close (s);

    g_pristine = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);
    store_walk (1);
    path = g_build_filename (seaf_dir, "seafile.db", NULL);
    db_snapshot (&g_dbs[0], path);
    g_free (path);
    path = g_build_filename (ccnet_dir, "ccnet.db", NULL);
    db_snapshot (&g_dbs[1], path);
    g_free (path);
    g_free (seaf_dir);
    g_free (ccnet_dir);
    return 0;
}

static GString *substitute (const uint8_t *data, size_t size)
{
    GString *out = g_string_sized_new (size + 128);
    for (size_t i = 0; i < size; i++) {
        if (data[i] == '{' && i + 2 < size && data[i + 2] == '}') {
            const char *rep = NULL;
            switch (data[i + 1]) {
            case 'R': rep = g_repo_id; break;
            case 'T': rep = g_sync_token; break;
            case 'V': rep = g_view_token; break;
            case 'U': rep = g_upload_token; break;
            }
            if (rep) {
                g_string_append (out, rep);
                i += 2;
                continue;
            }
        }
        g_string_append_c (out, (char)data[i]);
    }
    return out;
}

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
    GString *req;
    char buf[65536];
    size_t off = 0;
    int s;

    if (size == 0)
        return -1;
    ensure_web_token (&g_view_token, g_file_id, "view");
    ensure_web_token (&g_upload_token, "{\"parent_dir\":\"/\"}", "upload");
    req = substitute (data, size);

    s = connect_server ();
    if (s < 0)
        die ("connect");
    while (off < req->len) {
        ssize_t n = send (s, req->str + off, req->len - off, MSG_NOSIGNAL);
        if (n <= 0)
            break; /* the server closed early (e.g. a parse error): read what it sent */
        off += (size_t)n;
    }
    shutdown (s, SHUT_WR);
    for (;;) {
        ssize_t n = recv (s, buf, sizeof (buf), 0);
        if (n <= 0)
            break;
        if (g_verbose) /* SEAF_FUZZ_VERBOSE=1: show the response, for triage */
            fwrite (buf, 1, (size_t)n, stderr);
    }
    close (s);
    g_string_free (req, TRUE);

    db_reset (&g_dbs[0]);
    db_reset (&g_dbs[1]);
    store_walk (0);
    return 0;
}

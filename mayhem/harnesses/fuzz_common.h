/* Shared prologue for the seafile-server harnesses: the headers seaf-server's own sources use,
 * and the one global the common/ object code links against. seaf-server.c defines
 * `SeafileSession *seaf`; the harnesses link every seaf-server object except seaf-server.o (it
 * holds main()), so they define it here. The entry points fuzzed below never dereference it. */
#include "common.h"
#include <glib.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "seafile-session.h"
#include "utils.h"
#include "log.h"

SeafileSession *seaf = NULL;

/* Keep seaf_warning()/g_log noise off stderr; the log level is fixed once, not per input. */
static void fuzz_quiet_log (const gchar *d, GLogLevelFlags l, const gchar *m, gpointer u) {}
static void fuzz_init_once (void)
{
    static int done = 0;
    if (done) return;
    done = 1;
    g_log_set_default_handler (fuzz_quiet_log, NULL);
}

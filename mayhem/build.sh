#!/usr/bin/env bash
#
# mayhem/build.sh — seafile-server: build seaf-server with upstream's autotools build, then link the
# libFuzzer harnesses in mayhem/harnesses/ against its objects (every seaf-server object except
# seaf-server.o, which holds main()). Two builds:
#   1. the fuzz build, in tree (lib/Makefile.am runs valac on srcdir-relative paths, so upstream's
#      build is in-tree only), with $SANITIZER_FLAGS $DEBUG_FLAGS;
#   2. the test build, with normal flags, in mayhem/build-test/src (gitignored): a copy of the
#      tracked + untracked-not-ignored files, so it never sees the fuzz build's objects.
# Re-runnable and offline: every dependency is apt or /opt/toolchains/deps/libevhtp.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
# Debian names the RPC generator searpc-codegen; lib/Makefile.am wants searpc-codegen.py on PATH.
export PATH="$SRC/mayhem/bin:$PATH"
EVHTP=/opt/toolchains/deps/libevhtp
PKGS="glib-2.0 gobject-2.0 libsearpc jansson libevent zlib openssl hiredis libcurl libjwt libargon2 libarchive sqlite3 uuid"
CONF_ARGS=(--disable-fuse --disable-python CPPFLAGS="-I$EVHTP/include" LDFLAGS="-L$EVHTP/lib" LIBS="-lonig")

# configure_and_make <tree> <cflags> <stampdir>: (re)configure only when the tree is unconfigured
# or the flags changed, then make (a no-op on an already-built tree).
configure_and_make() {
  local tree="$1" cflags="$2" stamp="$3/configure-flags"
  mkdir -p "$3"
  ( cd "$tree"
    [ -x configure ] || ./autogen.sh
    if [ ! -f config.status ] || [ ! -f "$stamp" ] || [ "$(cat "$stamp")" != "$CC $cflags" ]; then
      ./configure "${CONF_ARGS[@]}" CC="$CC" CFLAGS="$cflags"
      # new flags: drop objects built with the old ones (make does not track CFLAGS)
      make clean >/dev/null
      printf '%s' "$CC $cflags" > "$stamp"
    fi
    make -j"$MAYHEM_JOBS" )
}

# link_flags <tree>: the seaf-server objects + libraries a harness links against.
link_objs() {
  local t="$1"
  ls "$t"/server/*.o | grep -v '/seaf-server\.o$'
  echo "$t/lib/.libs/libseafile_common.a" "$t/common/cdc/.libs/libcdc.a"
}
LIBS_LINK="-L$EVHTP/lib -levhtp -lonig $(pkg-config --libs $PKGS) -lpthread -lm"
inc_flags() {
  local t="$1"
  echo "-DHAVE_CONFIG_H -DSEAFILE_SERVER -DFULL_FEATURE -I$t -I$t/include -I$t/lib -I$t/common -I$t/server -I$EVHTP/include $(pkg-config --cflags $PKGS)"
}

# 1) Test build (normal flags) from a copy of the source tree.
TB="$SRC/mayhem/build-test"
mkdir -p "$TB/src"
git ls-files -z -co --exclude-standard | grep -zvE '^(mayhem/build-|fuzz_|ctrf-report)' | tar --null -T - -cf - | tar -xf - -C "$TB/src"
configure_and_make "$TB/src" "-O1 -g $COVERAGE_FLAGS" "$TB"
# shellcheck disable=SC2046
$CC -O1 -g $COVERAGE_FLAGS $(inc_flags "$TB/src") -I"$SRC/mayhem/harnesses" \
  "$SRC/mayhem/selftest.c" $(link_objs "$TB/src") $LIBS_LINK $COVERAGE_FLAGS -o "$TB/seafile-selftest"

# 2) Fuzz build (sanitized, DWARF 3), in tree.
FB="$SRC/mayhem/build-fuzz"
configure_and_make "$SRC" "-O1 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link" "$FB"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$FB/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$FB/standalone_main.o"
# fuzz_cdc: rabin-checksum.c's table setup (cdc_init, run once per process) computes
# `INT64 (1) << 63` on a signed long long, which UBSan's shift-base check rejects before any input
# is read. For fuzz_cdc and fuzz_http (seaf-server's main() and the harness both call cdc_init),
# cdc.c and rabin-checksum.c are recompiled with only shift-base relaxed (ASan and the rest of
# UBSan still halt) and linked ahead of libcdc.a.
CDC_RELAX="-fno-sanitize=shift-base"
for f in cdc rabin-checksum; do
  # shellcheck disable=SC2046
  $CC -O1 $SANITIZER_FLAGS $CDC_RELAX $DEBUG_FLAGS -fsanitize=fuzzer-no-link $(inc_flags "$SRC") \
    -c "$SRC/common/cdc/$f.c" -o "$FB/cdc-$f.o"
done
# libevhtp bundles Oniguruma, and its regposix.c.o defines regcomp/regexec/regfree over Oniguruma's
# own (smaller) regex_t. In a plain link those win, because nothing else defines the symbols. With
# ASan the runtime's weak regcomp interceptor already defines them, so the archive member is never
# pulled in and evhtp_set_regex_cb() ends up in glibc's regcomp, which writes a glibc-sized regex_t
# into evhtp's Oniguruma-sized one. Linking the two members explicitly restores the plain-link
# binding (their strong definitions beat the weak interceptors).
# fuzz_http creates its sqlite DBs from upstream's shipped schema (scripts/sql/sqlite/): the
# CREATE TABLEs compiled into repo-mgr.c lag behind it (no RepoInfo.type, which every repo lookup
# selects). Embedded as C strings so the harness reads nothing from /mayhem at run time.
python3 - "$SRC/scripts/sql/sqlite" "$FB/fuzz_http_schema.h" <<'PY'
import json, sys
d, out = sys.argv[1], sys.argv[2]
def lit(names):
    return json.dumps("".join(open(f"{d}/{n}").read() for n in names))
with open(out, "w") as f:
    f.write("/* generated by mayhem/build.sh from scripts/sql/sqlite/ */\n")
    f.write("static const char FUZZ_SEAFILE_SQL[] = %s;\n" % lit(["seafile.sql"]))
    f.write("static const char FUZZ_CCNET_SQL[] = %s;\n" % lit(["user.sql", "groupmgr.sql", "org.sql"]))
PY
mkdir -p "$FB/evhtp-posix"
( cd "$FB/evhtp-posix" && ar x "$EVHTP/lib/libevhtp.a" regposix.c.o regposerr.c.o )
EVHTP_POSIX="$FB/evhtp-posix/regposix.c.o $FB/evhtp-posix/regposerr.c.o"
for h in fs_object commit utils_path crypt cdc http; do
  extra="$EVHTP_POSIX"
  case "$h" in cdc|http) extra="$extra $FB/cdc-cdc.o $FB/cdc-rabin-checksum.o";; esac
  # shellcheck disable=SC2046
  $CC -O1 $SANITIZER_FLAGS $DEBUG_FLAGS $(inc_flags "$SRC") -I"$FB" -c "$SRC/mayhem/harnesses/fuzz_$h.c" -o "$FB/fuzz_$h.o"
  # shellcheck disable=SC2046
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$FB/fuzz_$h.o" "$FB/lsan_off.o" $extra \
    $(link_objs "$SRC") $LIBS_LINK -o "$SRC/fuzz_$h"
  # shellcheck disable=SC2046
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$FB/standalone_main.o" "$FB/fuzz_$h.o" "$FB/lsan_off.o" $extra \
    $(link_objs "$SRC") $LIBS_LINK -o "$SRC/fuzz_$h-standalone"
done
echo "built: $(ls "$SRC"/fuzz_* | tr '\n' ' ')"

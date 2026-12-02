# syntax=docker/dockerfile:1.7
#
# Commit image for seafile-server (haiwen/seafile-server): the C seaf-server core built with
# autotools against Debian's packaged libsearpc / libevhtp, plus libFuzzer harnesses over its
# object deserializers, path helpers, compression, crypto and content-defined chunking.
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
ARG SOURCE_DATE_EPOCH
ARG SANITIZER_FLAGS
ARG COVERAGE_FLAGS=
ARG MAYHEM_JOBS=

# Every build dependency comes from (snapshot-pinnable) Debian apt, including libsearpc
# (searpc-codegen.py) and libevhtp, which upstream CI builds from source.
USER root
RUN ([ -n "$SOURCE_DATE_EPOCH" ] && repro-sources-list.sh || true) \
 && apt-get update \
 && apt-get install -yq --no-install-recommends \
      cmake autoconf automake libtool intltool pkg-config valac python3 \
      libglib2.0-dev libsearpc-dev libjansson-dev libevent-dev zlib1g-dev \
      libssl-dev libhiredis-dev libcurl4-openssl-dev libjwt-dev libargon2-dev \
      libarchive-dev libsqlite3-dev uuid-dev libonig-dev \
 && rm -rf /var/lib/apt/lists/*

# seaf-server needs haiwen's libevhtp fork (evhtp_set_hook, request->keepalive); Debian's
# libevhtp-dev is the incompatible upstream API. Static, uninstrumented, DWARF-3, built out of tree
# from its pinned source (SPEC 6.2 item 19), with upstream CI's own cmake options (ci/run.py).
ARG EVHTP_COMMIT=18c649203f009ef1d77d6f8301eba09af3777adf
ARG EVHTP_SHA256=04685378b899aca79f6971e840c79d86f683a92454db39b2fa2e3124aeefed46
RUN d=/opt/toolchains/deps/libevhtp-${EVHTP_COMMIT} && mkdir -p "$d/src" /tmp/dep-build \
 && curl -fsSL -o /tmp/dep.tgz https://codeload.github.com/haiwen/libevhtp/tar.gz/${EVHTP_COMMIT} \
 && echo "${EVHTP_SHA256}  /tmp/dep.tgz" | sha256sum -c - \
 && tar -xzf /tmp/dep.tgz --strip-components=1 -C "$d/src" \
 && cmake -S "$d/src" -B /tmp/dep-build -DEVHTP_DISABLE_SSL=ON -DEVHTP_BUILD_SHARED=OFF \
      -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DCMAKE_INSTALL_PREFIX="$d" -DCMAKE_INSTALL_LIBDIR=lib \
      -DCMAKE_C_FLAGS="-std=gnu17 -O2 -g -gdwarf-3 -fPIC" \
 && cmake --build /tmp/dep-build -j"$(nproc)" && cmake --install /tmp/dep-build \
 && rm -rf /tmp/dep-build /tmp/dep.tgz && chmod -R a+rX "$d" \
 && ln -sfn "$d" /opt/toolchains/deps/libevhtp
USER mayhem

WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

RUN if [ -x /opt/mayhem/ccache/prefill ]; then /opt/mayhem/ccache/prefill bash mayhem/build.sh; \
    else bash mayhem/build.sh; fi

RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem

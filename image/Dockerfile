# syntax=docker/dockerfile:1
#
# The coverage pipeline image, built from source in three stages:
#
#   toolchain  builds the LLVM 19 fork (clang with the DFSan logging pass,
#              dfsan_parse, llvm-cov) from the `llvm-src` build context
#   final      Ubuntu with the Python environment, z3, AFL++ and the model
#              command-line tool, plus the toolchain at /opt/llvm and the
#              `pipeline` and `apps` build contexts under /opt/tractor
#
# Build it with `make image`; versions.env in this directory names every
# version and source.  Nothing here holds a key or a login.

ARG UBUNTU=ubuntu:24.04
FROM ${UBUNTU} AS toolchain
ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake ninja-build python3 git file ccache \
        libz3-dev zlib1g-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# LINK_JOBS: parallel links; each can take 6 GB.
ARG LINK_JOBS=4
RUN --mount=type=bind,from=llvm-src,target=/src \
    --mount=type=cache,target=/root/.cache/ccache \
    cmake -G Ninja -S /src/llvm -B /build \
        -DCMAKE_BUILD_TYPE=Release \
        -DLLVM_ENABLE_ASSERTIONS=ON \
        -DCOMPILER_RT_DEBUG=ON \
        "-DLLVM_ENABLE_PROJECTS=clang;clang-tools-extra;lld;compiler-rt" \
        "-DLLVM_ENABLE_RUNTIMES=libcxx;libcxxabi;libunwind" \
        -DLLVM_TARGETS_TO_BUILD=X86 \
        -DLLVM_INCLUDE_TESTS=OFF \
        -DLLVM_APPEND_VC_REV=OFF \
        -DCLANG_VENDOR=DIODE \
        -DLLVM_ENABLE_ZLIB=FORCE_ON \
        -DLLVM_ENABLE_ZSTD=OFF \
        -DLLVM_ENABLE_LIBXML2=OFF \
        -DLLVM_ENABLE_LIBEDIT=OFF \
        -DLLVM_ENABLE_LIBPFM=OFF \
        -DLLVM_ENABLE_TERMINFO=OFF \
        -DLLVM_CCACHE_BUILD=ON \
        -DCMAKE_INSTALL_PREFIX=/opt/llvm \
        -DLLVM_PARALLEL_LINK_JOBS=${LINK_JOBS} \
    && DESTDIR=/stage cmake --build /build --target install \
    && rm -rf /build \
    && P=/stage/opt/llvm \
    && test -x $P/bin/clang && test -x $P/bin/dfsan_parse \
    && rm -rf $P/bin/llvm-config $P/lib/cmake \
    && find $P -type f \( -perm -u+x -o -name '*.so*' \) -exec sh -c \
        'file -b "$1" | grep -q "^ELF" && strip --strip-unneeded "$1" 2>/dev/null || true' _ {} \; \
    && { find $P -name '*.a' -exec strip --strip-debug {} + 2>/dev/null || true; }


FROM ${UBUNTU} AS final
ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8

# Building target libraries, the libraries the toolchain links against,
# AFL++, and Node for the model command-line tool.
ARG AFLPP_DEB
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3.12 python3.12-venv python3.12-dev \
        build-essential make cmake autoconf automake libtool pkg-config bear \
        libz3-4 zlib1g zlib1g-dev libffi-dev \
        ca-certificates wget unzip xz-utils bzip2 file patch procps util-linux git \
        afl++=${AFLPP_DEB} nodejs npm \
    && rm -rf /var/lib/apt/lists/*

ARG CLAUDE_CLI
RUN npm install -g --no-fund --no-audit @anthropic-ai/claude-code@${CLAUDE_CLI} \
    && claude --version

ENV TRACTOR_HOME=/opt/tractor
ENV COMFORT_FUZZ_VENV=${TRACTOR_HOME}/venv

# The Python environment; z3 at the version the pipeline was developed on
# (setuptools < 81 keeps pkg_resources, which z3 4.8.5 imports).
ARG Z3_URL
ARG Z3_SHA256
ARG Z3_VERSION
COPY --from=pipeline reqs-image.txt /tmp/reqs.txt
RUN python3.12 -m venv ${COMFORT_FUZZ_VENV} \
    && ${COMFORT_FUZZ_VENV}/bin/pip install --no-cache-dir --upgrade pip "setuptools<81" wheel \
    && ${COMFORT_FUZZ_VENV}/bin/pip install --no-cache-dir -r /tmp/reqs.txt \
    && site=${COMFORT_FUZZ_VENV}/lib/python3.12/site-packages \
    && rm -rf /tmp/reqs.txt ${site}/tests \
    && wget --https-only -q -O /tmp/z3.zip "${Z3_URL}" \
    && echo "${Z3_SHA256}  /tmp/z3.zip" | sha256sum -c - \
    && unzip -q -j /tmp/z3.zip "*/bin/libz3.so" -d ${COMFORT_FUZZ_VENV}/lib \
    && mkdir -p ${site}/z3 && unzip -q -j /tmp/z3.zip "*/python/z3/*" -d ${site}/z3 \
    && rm /tmp/z3.zip \
    && echo "${COMFORT_FUZZ_VENV}/lib" > /etc/ld.so.conf.d/tractor.conf && ldconfig \
    && [ "$(${COMFORT_FUZZ_VENV}/bin/python -c 'import z3; print(z3.get_version_string())')" = "${Z3_VERSION}" ]

COPY --from=toolchain /stage/opt/llvm/ /opt/llvm/
COPY --from=pipeline / ${TRACTOR_HOME}/comfortfuzz/
COPY --from=apps / ${TRACTOR_HOME}/benchmark-apps/
RUN install -m 0755 ${TRACTOR_HOME}/comfortfuzz/image/entrypoint.sh /usr/local/bin/tractor-entrypoint \
    && install -m 0755 ${TRACTOR_HOME}/comfortfuzz/image/brcov /usr/local/bin/brcov \
    && ${COMFORT_FUZZ_VENV}/bin/python -m compileall -q ${TRACTOR_HOME}/comfortfuzz \
    && chmod -R a+rX ${TRACTOR_HOME}

ARG IMAGE_VERSION=unknown
ARG SOURCE_URL=
LABEL org.opencontainers.image.title="aarno-tractor-coverage" \
      org.opencontainers.image.description="Branch-coverage pipeline for C libraries: a model-written harness, AFL++, DIODE and a per-direction account" \
      org.opencontainers.image.version="${IMAGE_VERSION}" \
      org.opencontainers.image.source="${SOURCE_URL}" \
      org.opencontainers.image.licenses="MIT"

# The pipeline runs from the image and is never written; all state is in the
# /work volume: one directory per library, and the home directory.
ENV PATH=/opt/llvm/bin:${COMFORT_FUZZ_VENV}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    LLVM_HOME=/opt/llvm \
    COMFORT_FUZZ_HOME=${TRACTOR_HOME}/comfortfuzz \
    BENCHMARK_APPS_HOME=${TRACTOR_HOME}/benchmark-apps \
    PYTHONPATH=${TRACTOR_HOME}/comfortfuzz \
    COMFORT_RUNNER=dfsan \
    HOME=/work/home \
    IMAGE_VERSION=${IMAGE_VERSION}

WORKDIR /work
ENTRYPOINT ["/usr/local/bin/tractor-entrypoint"]
CMD ["brcov", "help"]

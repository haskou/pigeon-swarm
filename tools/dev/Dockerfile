# SPDX-License-Identifier: AGPL-3.0-only
# Pigeon Swarm dev toolchain image. Built and run only through ./dev.
# Reproducibility: base pinned by digest (multi-arch index: amd64 + arm64),
# Rust and every tool pinned by exact version, cargo tools built with --locked.
#
# Base: rust:1.99.1-bookworm
#   index digest sha256:48b7f435b8fc6378ce43b44f15e3a47fd8919b2825f835c39bd4bd3da50af5b8
#   (resolved 2026-10-22; same digest as rust:1-bookworm that day)
# To bump: pull the new tag, read its index digest with
#   docker buildx imagetools inspect rust:<ver>-bookworm
# then change the FROM line and the tool versions below, and run `./dev @build`.
FROM rust:1.99.1-bookworm@sha256:48b7f435b8fc6378ce43b44f15e3a47fd8919b2825f835c39bd4bd3da50af5b8

ENV DEBIAN_FRONTEND=noninteractive

# System packages (nothing here is for Go or bindgen: Cargo.lock has no boring-sys, and
# aws-lc-sys is built through the `cc` builder with no Go step):
#  - protobuf-compiler : protoc (Debian 12 ships 3.21.12), for the prost build scripts
#    of pigeon-proto, libsignal-protocol and spqr
#  - clang : the C compiler of the wasm32-unknown-unknown build of sqlite-wasm-rs (through
#    rusqlite; ring and minicov are not in the wasm32 graph; the host build uses the
#    base image's gcc)
#  - cmake, pkg-config : the cmake fallback builder of aws-lc-sys, and the pkg-config
#    lookups of native build scripts
#  - lld : kept from the earlier image; no file of the tree selects it as the linker
#  - python3-venv : to host the `reuse` linter
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      protobuf-compiler \
      clang lld cmake pkg-config \
      python3-venv \
 && rm -rf /var/lib/apt/lists/*

# Toolchain components + wasm target (web client / spike S1 use the same image).
RUN rustup component add clippy rustfmt llvm-tools \
 && rustup target add wasm32-unknown-unknown

# Cargo tools, exact versions, from source with --locked (works on arm64 and amd64). Separate layers: bumping one tool does not
# rebuild the others. Cache mounts keep the downloaded crates between image builds (they are not in the image).
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo install --locked just@1.59.0
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo install --locked cargo-nextest@0.9.149
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo install --locked cargo-deny@0.20.2
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo install --locked cargo-llvm-cov@0.9.1
# cargo-about writes the third-party notices of the Linux binaries (`just notices`, about.toml). Its
# binary needs the `cli` feature: the crate has no default feature, and without it cargo installs nothing.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo install --locked --features cli cargo-about@0.9.3

# reuse (FSFE REUSE linter, Python) in its own venv. Every package, including the transitive ones, comes from a requirements file
# that pins each file by sha256 (generated from the .in files next to it, see docs/dev.md). pip refuses any file whose hash is not
# listed (--require-hashes) and resolves nothing by itself (--no-deps). Everything must be a wheel except reuse: its 6.2.0 release
# has an sdist and one x86_64 wheel for Python 3.10 only, so it is built from the hashed sdist, with the build backend
# (poetry-core, its own hashed file) installed first and build isolation off: an isolated build would fetch its backend from PyPI
# without any hash check. The venv's own pip and setuptools are the ones of the pinned base image's Debian python3-venv.
COPY requirements.txt requirements-build.txt /tmp/pip/
RUN python3 -m venv /opt/reuse \
 && /opt/reuse/bin/pip install --no-cache-dir --no-deps --require-hashes \
      --only-binary=:all: -r /tmp/pip/requirements-build.txt \
 && /opt/reuse/bin/pip install --no-cache-dir --no-deps --require-hashes \
      --no-build-isolation --only-binary=:all: --no-binary=reuse \
      -r /tmp/pip/requirements.txt \
 && /opt/reuse/bin/pip uninstall --yes poetry-core \
 && /opt/reuse/bin/pip check \
 && rm -rf /tmp/pip \
 && ln -s /opt/reuse/bin/reuse /usr/local/bin/reuse \
 && reuse --version

# shellcheck, from the upstream release archive (static binary) for the build machine's architecture, with the archive's sha256
# checked before it is unpacked. Checksums are the ones GitHub shows for the release assets of
# https://github.com/koalaman/shellcheck/releases/tag/v0.11.0 and were recomputed from the downloaded files (2026-10-23). Bump:
# change the version and both checksums together.
ARG SHELLCHECK_VERSION=0.11.0
ARG SHELLCHECK_SHA256_X86_64=8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198
ARG SHELLCHECK_SHA256_AARCH64=12b331c1d2db6b9eb13cfca64306b1b157a86eb69db83023e261eaa7e7c14588
RUN set -eu; \
    machine="$(uname -m)"; \
    case "$machine" in \
      x86_64)  expected="$SHELLCHECK_SHA256_X86_64" ;; \
      aarch64) expected="$SHELLCHECK_SHA256_AARCH64" ;; \
      *) echo "shellcheck: no pinned checksum for architecture $machine" >&2; exit 1 ;; \
    esac; \
    archive="shellcheck-v${SHELLCHECK_VERSION}.linux.${machine}.tar.xz"; \
    curl -fsSL -o "/tmp/$archive" \
      "https://github.com/koalaman/shellcheck/releases/download/v${SHELLCHECK_VERSION}/${archive}"; \
    echo "${expected}  /tmp/${archive}" | sha256sum -c -; \
    tar -xJf "/tmp/$archive" -C /tmp; \
    install -m 0755 "/tmp/shellcheck-v${SHELLCHECK_VERSION}/shellcheck" /usr/local/bin/shellcheck; \
    rm -rf "/tmp/$archive" "/tmp/shellcheck-v${SHELLCHECK_VERSION}"; \
    shellcheck --version | grep -qx "version: ${SHELLCHECK_VERSION}"

# sccache (compiler cache), from the upstream release archive (static musl binary) for the build machine's architecture, with the
# archive's sha256 checked before it is unpacked. The checksums are the ones GitHub shows for the release assets of
# https://github.com/mozilla/sccache/releases/tag/v0.18.0, equal to the published `.sha256` files and recomputed from the
# downloaded files (2026-10-24); upstream signs nothing else. Bump: change the version and both checksums together. The image only
# carries the binary: `./dev` turns it on per run (RUSTC_WRAPPER, the pigeon-sccache volume at /sccache, incremental builds off;
# tools/dev/sccache.sh), so every other user of this image (the mutants recipes, derived images) compiles without a cache.
ARG SCCACHE_VERSION=0.18.0
ARG SCCACHE_SHA256_X86_64=45f1447fbe231e3037bde351ef70677dd212216c8d62ae7ca409fecc4d6acc89
ARG SCCACHE_SHA256_AARCH64=2b3284d5da3b46a47dc4229e75bb7b88ac4aa99c8d754fb7d2f84997e5a4354a
RUN set -eu; \
    machine="$(uname -m)"; \
    case "$machine" in \
      x86_64)  expected="$SCCACHE_SHA256_X86_64" ;; \
      aarch64) expected="$SCCACHE_SHA256_AARCH64" ;; \
      *) echo "sccache: no pinned checksum for architecture $machine" >&2; exit 1 ;; \
    esac; \
    name="sccache-v${SCCACHE_VERSION}-${machine}-unknown-linux-musl"; \
    curl -fsSL -o "/tmp/${name}.tar.gz" \
      "https://github.com/mozilla/sccache/releases/download/v${SCCACHE_VERSION}/${name}.tar.gz"; \
    echo "${expected}  /tmp/${name}.tar.gz" | sha256sum -c -; \
    tar -xzf "/tmp/${name}.tar.gz" -C /tmp; \
    install -m 0755 "/tmp/${name}/sccache" /usr/local/bin/sccache; \
    rm -rf "/tmp/${name}.tar.gz" "/tmp/${name}"; \
    sccache --version | grep -qx "sccache ${SCCACHE_VERSION}"

# lychee (offline Markdown and HTML link and fragment checker, `tools/flows/links_gate.py`), from the upstream release archive
# (static musl binary) for the build machine's architecture, with the archive's sha256 checked before it is unpacked. The
# checksums are the published `.sha256` files of https://github.com/lycheeverse/lychee/releases/tag/lychee-v0.24.2, recomputed
# from the downloaded files (2026-11-16). Bump: change the version and both checksums together.
ARG LYCHEE_VERSION=0.24.2
ARG LYCHEE_SHA256_X86_64=73657a111819a30c47c08352896796f23d64e4eb2b3ed39b6d32149241566fc5
ARG LYCHEE_SHA256_AARCH64=5d0b0e3aeab240f41920c633a6eaf97599be6eedda034b36e858ede7dba5e535
RUN set -eu; \
    machine="$(uname -m)"; \
    case "$machine" in \
      x86_64)  expected="$LYCHEE_SHA256_X86_64" ;; \
      aarch64) expected="$LYCHEE_SHA256_AARCH64" ;; \
      *) echo "lychee: no pinned checksum for architecture $machine" >&2; exit 1 ;; \
    esac; \
    name="lychee-${machine}-unknown-linux-musl"; \
    curl -fsSL -o "/tmp/${name}.tar.gz" \
      "https://github.com/lycheeverse/lychee/releases/download/lychee-v${LYCHEE_VERSION}/${name}.tar.gz"; \
    echo "${expected}  /tmp/${name}.tar.gz" | sha256sum -c -; \
    tar -xzf "/tmp/${name}.tar.gz" -C /tmp; \
    install -m 0755 "/tmp/${name}/lychee" /usr/local/bin/lychee; \
    rm -rf "/tmp/${name}.tar.gz" "/tmp/${name}"; \
    lychee --version | grep -qx "lychee ${LYCHEE_VERSION}"

# Standard library of the two foreign triples the lint rows read, at the toolchain the base image pins. The host std ships with
# the base and wasm32-unknown-unknown is added above, so the image holds exactly four triples. The consumers are the `just clippy`
# rows of `pigeon-platform` (wasm32, `x86_64-pc-windows-msvc`, `aarch64-apple-darwin`) and `pigeon-win32`
# (`x86_64-pc-windows-msvc`), the compiler oracle `tools/dev/lint-oracle.sh` that reruns those rows, `WINDOWS_TARGET` of
# `tools/guards/tests/unsafe_leaf_lints.rs` and the wasm32 row of the card tier (`card-clippy-wasm`, run by `just ci-crate`
# through `_card-tier` in the justfile; docs/dev.md, "Per-target checks"). A late layer on purpose: the layers above stay in the
# build cache. `rustup target add` installs the component of the active toolchain; the image has exactly one
# (RUSTUP_AUTO_INSTALL=0). The host triple is read from `rustc -vV`, so the amd64 and the arm64 build pass the same check. The
# layer checks both that each of the four triples is present and that the list holds exactly four, so an extra std fails the build
# too. The android and ios std of the mobile compile gate (ADR 0020 section 6, F2) go into a derived image of their own when that
# gate exists.
RUN rustup target add x86_64-pc-windows-msvc aarch64-apple-darwin \
 && host="$(rustc -vV | sed -n 's/^host: //p')" \
 && test -n "${host}" \
 && installed="$(rustup target list --installed | sort | tr '\n' ' ')" \
 && for triple in "${host}" wasm32-unknown-unknown x86_64-pc-windows-msvc aarch64-apple-darwin; do \
      case " ${installed}" in *" ${triple} "*) ;; *) echo "rust-std of ${triple} is missing" >&2; exit 1 ;; esac; \
    done \
 && count="$(rustup target list --installed | wc -l | tr -d ' ')" \
 && { test "${count}" = 4 || { echo "expected exactly four rust-std triples, found ${count}" >&2; exit 1; }; }

# Linux libraries that the Dioxus desktop client links (wry, tao and muda: WebKitGTK 4.1 and GTK 3). They come from the Debian
# snapshot of the base image (the stamp is in the base's own apt sources comment), so every transitive package is fixed too, and
# the direct ones are pinned by version; the check after the install fails the build on a drift. Bump: change the stamp and the
# versions together. The source list is private to this layer, so the apt configuration of the image stays as the base has it.
# `Acquire::Check-Valid-Until=false` is needed because the Release files of a past snapshot carry a Valid-Until date that has passed; the
# signature is still checked against the local Debian keyring, the source is https, and the version check below holds the direct pins.
ARG DEBIAN_SNAPSHOT=20261020T213255Z
RUN set -eu; \
    pins="libwebkit2gtk-4.1-dev=2.50.6-1~deb12u2 libjavascriptcoregtk-4.1-dev=2.50.6-1~deb12u2 libgtk-3-dev=3.24.38-2~deb12u3 \
          libsoup-3.0-dev=3.2.3-0+deb12u2 libxdo-dev=1:3.20160805.1-5 pkg-config=1.8.1-1"; \
    key="signed-by=/usr/share/keyrings/debian-archive-keyring.gpg"; \
    { echo "deb [$key] https://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT} bookworm main"; \
      echo "deb [$key] https://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT} bookworm-security main"; } > /tmp/snapshot.list; \
    apt="apt-get -o Dir::Etc::sourcelist=/tmp/snapshot.list -o Dir::Etc::sourceparts=- -o Acquire::Check-Valid-Until=false"; \
    $apt update; $apt install -y --no-install-recommends $pins; \
    for pin in $pins; do test "$(dpkg-query -W -f='${Version}' "${pin%%=*}")" = "${pin#*=}"; done; \
    rm -rf /tmp/snapshot.list /var/lib/apt/lists/*

# cargo-mutants 27.1.0 (MIT licence, read from the crate's own Cargo.toml): the `mutants-diff` and `mutants` recipes of the
# justfile run it in copy mode on the group volume (docs/dev.md, "Group-run mutants"). `--root /opt/cargo-mutants` puts the binary
# at /opt/cargo-mutants/bin/cargo-mutants, which is NOT on PATH: `./dev cargo mutants` fails, and the recipes refuse a compiler
# cache (RUSTC_WRAPPER) before they start it. `--locked` uses the crate's published Cargo.lock; cargo checks a .crate against the
# checksum of the index, which is not the value recorded here, so the same RUN compares the downloaded file
# cargo-mutants-27.1.0.crate with sha256 07072e7bcdeb425d5e5fdbfd9f15a2c749e23cb2edf5ef40aee5876760ae1cf9 (recomputed from the
# downloaded file, 2026-11-10) and the build fails on a mismatch (the same pattern as the shellcheck and sccache archives above).
# Its build scripts and proc macros run here, at image build, never on the host. A layer of its own after every other tool layer:
# a bump rebuilds nothing before it. Bump: change the version and the sha256 here, in docs/dev.md and in the version check below,
# and record the licence.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo install --locked --root /opt/cargo-mutants cargo-mutants@27.1.0 \
 && set -- /usr/local/cargo/registry/cache/*/cargo-mutants-27.1.0.crate \
 && test "$#" = 1 \
 && echo "07072e7bcdeb425d5e5fdbfd9f15a2c749e23cb2edf5ef40aee5876760ae1cf9  $1" | sha256sum -c - \
 && test "$(/opt/cargo-mutants/bin/cargo-mutants mutants --version)" = "cargo-mutants 27.1.0"

# ./dev starts the container as root only to fix volume ownership, then drops to the caller's uid/gid (files created in the
# project are not root-owned). /sccache is the mount point of the shared compiler cache volume; it is world-writable in the image
# so a fresh volume copies that mode.
COPY entrypoint.sh /usr/local/bin/dev-entrypoint
RUN chmod 0755 /usr/local/bin/dev-entrypoint \
 && chmod 0777 /usr/local/cargo \
 && mkdir -p /w /target /sccache \
 && chmod 0777 /w /target /sccache

# `bash -lc` re-reads /etc/profile, which resets PATH on Debian and drops the
# cargo bin dir. Bake it into profile.d as well as ENV so login shells keep it.
RUN printf 'export PATH=/usr/local/cargo/bin:$PATH\n' > /etc/profile.d/pigeon-cargo.sh

ENV PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    CARGO_TARGET_DIR=/target \
    RUSTUP_AUTO_INSTALL=0 \
    CARGO_TERM_COLOR=auto \
    CARGO_INCREMENTAL=1
WORKDIR /w
ENTRYPOINT ["/usr/local/bin/dev-entrypoint"]
CMD ["bash"]

# SPDX-License-Identifier: AGPL-3.0-only
# Derived image for the wasm test stage (`just wasm`, a stage of `just ci`; card
# PS-068, ADR 0005 section 2.2 gate G1). On top of the pinned ./dev toolchain
# image it adds what `cargo test --target wasm32-unknown-unknown` needs to run:
# Node 22 (copied from the official image, pinned by digest), headless Chromium
# with its driver, and `wasm-bindgen-test-runner` at the version Cargo.lock
# names. The main image is not edited, so nobody rebuilds the 17-minute main
# image (CLAUDE.md, Toolchain). Built only by tools/dev/wasm/image.sh, which
# passes BASE (the ./dev image tag, itself built from a digest-pinned Rust image)
# and WASM_BINDGEN_VERSION (read from Cargo.lock: the runner must equal the
# `wasm-bindgen` crate, or the test fails with a schema mismatch).
#
# Node: node:22-bookworm
#   index digest sha256:63538dfe497cc29dfafdda25ada09b46db68a3f4cc205abf1f5d6bf0913f3384
#   (resolved 2026-10-22, Node 22.23.4; Debian's own nodejs 18 crashes V8 on the
#   libsignal wasm module, spike S1 section "Failures found outside libsignal").
# Chromium and chromedriver come from Debian bookworm's own packages (version
# printed at the start of every run). They are the one input that is not pinned
# by hash: bookworm-security replaces the old package, so an exact version pin
# would stop building within weeks.
# To bump Node: docker buildx imagetools inspect node:22-bookworm, then change
# NODE_IMAGE; the image tag changes with the file hash.
# No tag on purpose: building without --build-arg BASE fails (there is no such image).
ARG BASE=pigeon-dev
ARG NODE_IMAGE=node:22-bookworm@sha256:63538dfe497cc29dfafdda25ada09b46db68a3f4cc205abf1f5d6bf0913f3384
FROM ${NODE_IMAGE} AS node

FROM ${BASE}
ARG WASM_BINDGEN_VERSION
USER root
# The keylint base, when selected, carries the pinned analysis nightly whose toolchain
# stage requires wasm32-unknown-unknown. Install the target for every toolchain of the
# base, so a base rebuilt under an unchanged tag cannot leave this image without it.
RUN set -eu; \
    for toolchain in $(rustup toolchain list | awk '{print $1}'); do \
      rustup "+$toolchain" target add wasm32-unknown-unknown; \
      rustup "+$toolchain" target list --installed | grep -qx 'wasm32-unknown-unknown' \
        || { echo "dev: the $toolchain toolchain lacks the wasm32-unknown-unknown target" >&2; exit 1; }; \
    done \
 && chmod -R a+rX /usr/local/rustup
COPY --from=node /usr/local/bin/node /usr/local/bin/node
RUN apt-get update \
 && apt-get install -y --no-install-recommends chromium chromium-driver \
 && rm -rf /var/lib/apt/lists/*
# `wasm-bindgen-test-runner` is in this package. The cache mounts keep downloaded
# crates between builds; the build output goes to a throwaway directory, because
# the base image sets CARGO_TARGET_DIR=/target and a layer must not carry it.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    test -n "${WASM_BINDGEN_VERSION}" \
 && CARGO_TARGET_DIR=/tmp/wasm-bindgen-cli-build \
    cargo install --locked "wasm-bindgen-cli@${WASM_BINDGEN_VERSION}" \
 && rm -rf /tmp/wasm-bindgen-cli-build \
 && wasm-bindgen --version && wasm-bindgen-test-runner --version
# The entrypoint is the base image's: it starts as root and drops to the caller's
# uid/gid (DEV_UID/DEV_GID), so Node and Chromium never run as root.

# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# SPDX-License-Identifier: AGPL-3.0-only
# Test tool image of flow F09 (PS-1243, SL-HOLD-PS1243): the example
# `crates/libp2p-client/examples/f09_conflicting_identity.rs`, which signs records with the
# `test-support` signers of `pigeon-crypto` and stands in for a hostile node. This
# image is NEVER a product image: it is built only by
# e2e/flows/f09_verify_fingerprint/run.sh, it is not in the scan list of
# tools/dev/product-artifact-check.sh (that list is the node and the cli
# Dockerfiles), it builds with plain `cargo` and not through that checker (which
# would refuse the `test-support` symbols), and it uses download cache ids of its
# own (pigeon-f09-tool-*). It has no target cache mount (PS-1367): its build
# compiles from the tree it is given, never from the output of another tree.
# The build context is the repo root:
#
#   docker build -f e2e/flows/f09_verify_fingerprint/tool.Dockerfile -t pigeon-f09-tool:e2e .

ARG RUST_IMAGE=rust:1.99.1-bookworm@sha256:48b7f435b8fc6378ce43b44f15e3a47fd8919b2825f835c39bd4bd3da50af5b8
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

FROM ${RUST_IMAGE} AS builder

ENV DEBIAN_FRONTEND=noninteractive
# The packages of the cli image builder: protoc for the prost builds, clang and
# perl for the C dependencies (SQLCipher through pigeon-store).
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      protobuf-compiler \
      clang lld cmake pkg-config \
      perl \
 && rm -rf /var/lib/apt/lists/*

ARG CARGO_BUILD_JOBS=4
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS} \
    CARGO_TERM_COLOR=never \
    RUSTUP_AUTO_INSTALL=0 \
    RUSTFLAGS="--remap-path-prefix=/build=/src --remap-path-prefix=/usr/local/cargo=/cargo"

WORKDIR /build
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY apps ./apps
COPY vendor ./vendor

RUN --mount=type=cache,target=/usr/local/cargo/registry,id=pigeon-f09-tool-registry \
    --mount=type=cache,target=/usr/local/cargo/git,id=pigeon-f09-tool-git \
    cargo build --locked --release -p pigeon-libp2p-client --example f09_conflicting_identity \
 && install -D -m 0755 target/release/examples/f09_conflicting_identity /out/f09-tool

# The same writable places and owner as the cli image: the flow mounts the
# profile volume on /profile and the shared card volume on /share.
RUN install -d -m 0700 -o 65532 -g 65532 /out/share /out/profile

FROM ${RUNTIME_IMAGE} AS runtime

LABEL org.opencontainers.image.title="pigeon-f09-tool-e2e" \
      org.opencontainers.image.description="Pigeon Swarm F09 test tool, e2e only, never a product artifact" \
      org.opencontainers.image.licenses="AGPL-3.0-only"

COPY --from=builder /out/f09-tool /usr/local/bin/f09-tool
COPY --from=builder --chown=65532:65532 --chmod=0700 /out/share /share
COPY --from=builder --chown=65532:65532 --chmod=0700 /out/profile /profile

USER 65532:65532
WORKDIR /share
VOLUME ["/share", "/profile"]
ENTRYPOINT ["/usr/local/bin/f09-tool"]

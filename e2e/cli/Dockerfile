# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# SPDX-License-Identifier: AGPL-3.0-only
# Pigeon Swarm CLI image for the e2e skeleton flow. Same pinned bases
# and build recipe as the node image (Dockerfile at the repo root); the build
# context is the repo root, so run it from there:
#
#   docker build -f e2e/cli/Dockerfile -t pigeon-cli:e2e .
#
# e2e/harness/run.sh does exactly that. The image is for tests only: it is not
# published and nothing in it is a product artifact.

ARG RUST_IMAGE=rust:1.99.1-bookworm@sha256:48b7f435b8fc6378ce43b44f15e3a47fd8919b2825f835c39bd4bd3da50af5b8
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

FROM ${RUST_IMAGE} AS builder

ENV DEBIAN_FRONTEND=noninteractive
# Same packages as the node image builder: protoc for the prost builds. The C
# dependencies (aws-lc-sys, libsqlite3-sys, openssl-src, ring) build with the gcc
# of the base image through the cc crate; cmake is only the fallback builder of
# aws-lc-sys. perl runs the Configure of openssl-src (vendored OpenSSL of SQLCipher,
# through pigeon-store). clang and lld stay to equal tools/dev/Dockerfile.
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
# `clippy-driver` compiles the product (tools/dev/product-artifact-check.sh build): the base
# image has no clippy. This installs what rust-toolchain.toml names for its pinned channel
# (clippy and rustfmt) and nothing else; `--no-self-update` keeps rustup itself at the base image.
RUN rustup toolchain install --no-self-update
COPY crates ./crates
COPY apps ./apps
# The vendored `yamux` of the `[patch.crates-io]` entry: cargo refuses the
# manifest without it.
COPY vendor ./vendor
# The build check of the next step.
COPY tools/dev/product-artifact-check.sh ./tools/dev/product-artifact-check.sh

# Own cache ids for the registry and git downloads (content-keyed: the node image
# build and this one never share a download lock). There is no target cache mount
# on purpose: a mount shared by every checkout lets cargo reuse a crate
# another tree compiled (mtime fingerprint), so the image could ship binaries its
# tree did not build; the build compiles the whole dependency closure each time
# the sources layer changes. The build is
# `cargo build --locked --release -p pigeon-cli` run by the checker, which fails
# the image build if a `test-support` feature reached it (same step as
# the node image), through `clippy-driver` like the node image.
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=pigeon-cli-registry \
    --mount=type=cache,target=/usr/local/cargo/git,id=pigeon-cli-git \
    bash tools/dev/product-artifact-check.sh build --release -p pigeon-cli \
 && install -D -m 0755 target/release/pigeon-cli /out/pigeon-cli

# /share and /profile are the only writable places of the CLI container: the
# public contact card goes to /share, the profile files to /profile. /share is
# created here (no shell in the runtime stage) and owned by the runtime uid, so
# a fresh named volume mounted on /share inherits the ownership.
RUN install -d -m 0700 -o 65532 -g 65532 /out/share

# /profile is where the CLI keeps its profile: the SQLCipher database
# and its `<name>.rootkey` file. Same trick as /share: created owned by the
# runtime uid, so a fresh named volume mounted on /profile is writable by uid
# 65532 with the root filesystem read-only. The e2e harness mounts one named
# volume per CLI here and scans its files for the canaries.
RUN install -d -m 0700 -o 65532 -g 65532 /out/profile

FROM ${RUNTIME_IMAGE} AS runtime

LABEL org.opencontainers.image.title="pigeon-cli-e2e" \
      org.opencontainers.image.description="Pigeon Swarm CLI, e2e test image" \
      org.opencontainers.image.licenses="AGPL-3.0-only"

COPY --from=builder /out/pigeon-cli /usr/local/bin/pigeon-cli
# The third-party notices of the binary (about.toml, `just notices`), the same file the product ships
# beside the CLI; it holds the Zetetic text of SQLCipher and the OpenSSL text. The build fails when the
# file is missing.
COPY notices/pigeon-cli.txt /usr/share/doc/pigeon-cli/third-party-notices.txt
# --chmod: Docker 29 BuildKit drops the builder's 0700 on a COPY --chown.
COPY --from=builder --chown=65532:65532 --chmod=0700 /out/share /share
COPY --from=builder --chown=65532:65532 --chmod=0700 /out/profile /profile

USER 65532:65532
WORKDIR /share
VOLUME ["/share", "/profile"]
ENTRYPOINT ["/usr/local/bin/pigeon-cli"]

# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# SPDX-License-Identifier: AGPL-3.0-only
# Pigeon Swarm node image (spec §4.1): one process, one image, one node.
#
#   docker build -t pigeon-node:dev .          (from the repo root)
#
# The e2e harness builds and runs it: see e2e/README.md and docs/dev.md.
#
# Reproducibility (spec §7.4): both base images are pinned by index digest
# (multi-arch: amd64 + arm64), the toolchain version equals rust-toolchain.toml,
# and the build uses --locked. Known gap: apt packages in the builder stage are
# not version-pinned (same as tools/dev/Dockerfile); they do not end up in the
# runtime image.
#
# Runtime stage: distroless cc-debian12 (glibc + libgcc + libstdc++, no shell,
# no package manager), tag `nonroot`.
#   index digest sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
#   (resolved 2026-10-22). It has no libssl: the node must use rustls.
# To bump: `docker buildx imagetools inspect gcr.io/distroless/cc-debian12:nonroot`
# and change the digest in the FROM line of the `runtime` stage.
# The BuildKit frontend on line 1 (docker/dockerfile:1.7) is pinned by index
# digest too (resolved 2026-10-22); bump with
# `docker buildx imagetools inspect docker/dockerfile:1.7`. Same line in
# e2e/stub/Dockerfile and e2e/tcpdump/Dockerfile.

ARG RUST_IMAGE=rust:1.99.1-bookworm@sha256:48b7f435b8fc6378ce43b44f15e3a47fd8919b2825f835c39bd4bd3da50af5b8
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

# ---------------------------------------------------------------- builder ----
# Same base digest as tools/dev/Dockerfile. Toolchain packages mirror that
# file, so both shipped builders have one package set: protoc for the prost
# builds (pigeon-proto, libsignal-protocol, spqr). The C dependencies of the node
# (aws-lc-sys, libsqlite3-sys, ring) build with the gcc of the base image through
# the cc crate; cmake is only the fallback builder of aws-lc-sys. clang and lld
# stay to equal tools/dev/Dockerfile (nothing selects them on linux-gnu), and perl
# has no consumer in the node build. Nothing here is for Go or bindgen.
FROM ${RUST_IMAGE} AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      protobuf-compiler \
      clang lld cmake pkg-config \
      perl \
 && rm -rf /var/lib/apt/lists/*

# The Docker VM is small (~3.9 GiB): keep rustc parallelism low.
ARG CARGO_BUILD_JOBS=4
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS} \
    CARGO_TERM_COLOR=never \
    RUSTUP_AUTO_INSTALL=0 \
    RUSTFLAGS="--remap-path-prefix=/build=/src --remap-path-prefix=/usr/local/cargo=/cargo"

WORKDIR /build
# Only what cargo needs; everything else is excluded by .dockerignore.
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

# The pinned toolchain must be the one rust-toolchain.toml asks for.
RUN channel="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)" \
 && rustc --version | grep -q "rustc ${channel} " \
 || { echo "rust-toolchain.toml channel != image toolchain: $(rustc --version)" >&2; exit 1; }

# Build, then copy the binary out of the layer's own target dir. There is no
# target cache mount on purpose: a mount with a fixed id is shared by
# every checkout, and cargo reuses a crate when its source mtime is older than the
# cached output, so a build of one tree could ship crates compiled from another.
# Only the registry and git mounts stay (content-keyed downloads). The build is
# `cargo build --locked --release -p pigeon-node` and nothing else: no `--tests`
# or `--all-targets`, which would unify the dev-dependency `test-support`
# features of pigeon-crypto and pigeon-platform into the binary. The checker
# runs that build and fails the image build if any workspace crate was built
# with `test-support` or a test-only name is in a built file (tools/dev/product-artifact-check.sh).
# The same step compiles the workspace crates through `clippy-driver` with `-Dwarnings`; a plain
# release build of the binary is a compile error.
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=pigeon-node-registry \
    --mount=type=cache,target=/usr/local/cargo/git,id=pigeon-node-git \
    bash tools/dev/product-artifact-check.sh build --release -p pigeon-node \
 && install -D -m 0755 target/release/pigeon-node /out/pigeon-node

# /data is the only writable place of the node. Created here (no shell in the
# runtime stage) and owned by the runtime uid, so a fresh named volume mounted
# on /data inherits that ownership.
RUN install -d -m 0700 -o 65532 -g 65532 /out/data

# ---------------------------------------------------------------- runtime ----
FROM ${RUNTIME_IMAGE} AS runtime

LABEL org.opencontainers.image.title="pigeon-node" \
      org.opencontainers.image.description="Pigeon Swarm node (one process, one node)" \
      org.opencontainers.image.licenses="AGPL-3.0-only"

COPY --from=builder /out/pigeon-node /usr/local/bin/pigeon-node
# The third-party notices of the binary (about.toml, `just notices`): the licence texts that its MIT and
# BSD dependencies require to travel with it. The build fails when the file is missing.
COPY notices/pigeon-node.txt /usr/share/doc/pigeon-node/third-party-notices.txt
# --chmod: Docker 29 BuildKit drops the builder's 0700 on a COPY --chown.
COPY --from=builder --chown=65532:65532 --chmod=0700 /out/data /data

# Unprivileged user of the distroless `nonroot` variant (uid:gid 65532:65532).
# Numeric on purpose: orchestrators can verify "not root" without /etc/passwd.
USER 65532:65532
WORKDIR /data
# The node keeps its database here (config.rs default is the relative `data`).
ENV PIGEON_DATA_DIR=/data
VOLUME ["/data"]

# Run the container with `--read-only --cap-drop ALL
# --security-opt no-new-privileges`; only /data (volume) is writable
# (e2e/compose.yml does exactly that). The image has no shell or curl, so the
# HEALTHCHECK is the node binary itself in exec form: `pigeon-node health`
# exits 0 only when the node is listening and its store is writable
# (crates/node/src/health.rs). It reads PIGEON_DATA_DIR from the environment.
# The start period is more than twice the longest measured start with 3 full
# private networks: 50 s, read from the disk with 2.25 GiB of memory (ADR 0039
# section 2.4). A node that listens sooner is healthy sooner: until then the check
# runs every second.
HEALTHCHECK --interval=10s --timeout=5s --start-period=120s --start-interval=1s --retries=3 \
  CMD ["/usr/local/bin/pigeon-node","health"]

ENTRYPOINT ["/usr/local/bin/pigeon-node"]

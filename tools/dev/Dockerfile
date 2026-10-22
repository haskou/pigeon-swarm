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

# System packages:
#  - protobuf-compiler : protoc (Debian 12 ships 3.21.12)
#  - clang/libclang-dev/cmake/pkg-config/golang-go/perl : native builds of
#    libsignal (boring-sys, bindgen) and similar crates
#  - python3-venv : to host the `reuse` linter
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      protobuf-compiler \
      clang libclang-dev lld cmake pkg-config \
      golang-go \
      python3-venv \
 && rm -rf /var/lib/apt/lists/*

# Toolchain components + wasm target (web client / spike S1 use the same image).
RUN rustup component add clippy rustfmt llvm-tools \
 && rustup target add wasm32-unknown-unknown

# Cargo tools, exact versions, from source with --locked (works on arm64 and amd64).
# Separate layers: bumping one tool does not rebuild the others. Cache mounts
# keep the downloaded crates between image builds (they are not in the image).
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

# reuse (FSFE REUSE linter, Python) in its own venv.
RUN python3 -m venv /opt/reuse \
 && /opt/reuse/bin/pip install --no-cache-dir reuse==6.2.0 \
 && ln -s /opt/reuse/bin/reuse /usr/local/bin/reuse

# ./dev starts the container as root only to fix volume ownership, then drops
# to the caller's uid/gid (files created in the project are not root-owned).
COPY entrypoint.sh /usr/local/bin/dev-entrypoint
RUN chmod 0755 /usr/local/bin/dev-entrypoint \
 && chmod 0777 /usr/local/cargo \
 && mkdir -p /w /target \
 && chmod 0777 /w /target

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

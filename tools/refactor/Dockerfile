# SPDX-License-Identifier: AGPL-3.0-only
# Derived image for `just public-api`, the pinned analysis nightly of the key-type lint
# (tools/guards/keylint), the key recipes of the justfile and the census (tools/guards/key-bans/census.sh). It adds, on top of the pinned ./dev toolchain
# image, what rustdoc JSON needs: a pinned nightly toolchain (rustdoc JSON is unstable) and cargo-public-api,
# and `jq` to read the JSON. The base image
# is not edited, so nobody rebuilds the main image.
# Built on first use by tools/refactor/public-api.sh and tools/guards/key-bans/recipe.sh, which pass BASE=$(./dev @image).
ARG BASE
FROM ${BASE}

# Nightly pin: any nightly from nightly-2025-08-02 on is understood by
# cargo-public-api 0.50-0.52 (its README compatibility table). Bump both pins together
# (`ARG NIGHTLY` and tools/guards/keylint/pin.env; the keylint `toolchain` stage fails when they
# differ), then check that `just public-api <package>` still prints the same API on an unchanged tree.
ARG NIGHTLY=nightly-2026-10-01
ARG CARGO_PUBLIC_API=0.52.0
USER root
# cargo-public-api always runs `cargo +nightly`, and rustup refuses to link a custom toolchain
# under that name, so the pinned nightly's directory is also exposed as the `nightly` one.
# Minimal profile, host triple only: cargo-public-api runs `cargo +nightly rustdoc` on the host
# triple (tools/refactor/public-api.sh passes no --target), so the public-api rows need neither the
# `rust-docs-json` component nor any extra rust-std; the census adds the wasm32 rust-std in the last layer.
RUN rustup toolchain install "${NIGHTLY}" --profile minimal \
 && cd /usr/local/rustup/toolchains \
 && pinned="$(ls -d "${NIGHTLY}"-*)" \
 && ln -s "${pinned}" "nightly-${pinned#"${NIGHTLY}"-}" \
 && cargo +nightly --version \
 && chmod -R a+rX /usr/local/rustup
# The base image sets CARGO_TARGET_DIR=/target and a layer must not carry it: the install builds in
# its own folder and removes it in the same RUN (same pattern as the wasm-bindgen-cli RUN of
# tools/dev/wasm/Dockerfile), so /target stays empty and keeps the mode of the base image.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    CARGO_TARGET_DIR=/tmp/cargo-public-api-build \
    cargo install --locked "cargo-public-api@${CARGO_PUBLIC_API}" \
 && rm -rf /tmp/cargo-public-api-build
# jq, for the key recipes of the justfile (`key-currency`, `key-census`; tools/guards/key-bans): they
# read the rustdoc JSON that the pinned nightly writes. Exact Debian package versions; a Debian security
# update that replaces them fails this layer until the pins are read again. A layer after the
# cargo-public-api build, so a bump reuses it.
RUN apt-get update \
 && apt-get install -y --no-install-recommends jq=1.6-2.1+deb12u3 libjq1=1.6-2.1+deb12u3 \
 && rm -rf /var/lib/apt/lists/* \
 && jq --version
# The wasm32 rust-std of the pinned nightly, for the census reachability rule (tools/guards/key-bans/reach.py): it
# documents the dependencies of the members for each target the gate builds members for (host and wasm32-unknown-unknown).
# Its own layer after the others, so a bump of this line reuses the cargo-public-api build above.
RUN rustup target add wasm32-unknown-unknown --toolchain "${NIGHTLY}" \
 && chmod -R a+rX /usr/local/rustup \
 && rustup +nightly target list --installed

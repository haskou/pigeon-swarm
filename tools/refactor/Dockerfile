# SPDX-License-Identifier: AGPL-3.0-only
# Derived image for `just public-api` (PS-138). It adds, on top of the pinned
# ./dev toolchain image, the two things rustdoc JSON needs: a pinned nightly
# toolchain (rustdoc JSON is unstable) and cargo-public-api. The base image is
# not edited, so nobody rebuilds the 17-minute main image (CLAUDE.md, Toolchain).
# Built only by tools/refactor/public-api.sh, which passes BASE=$(./dev @image).
ARG BASE
FROM ${BASE}

# Nightly pin: any nightly from nightly-2025-08-02 on is understood by
# cargo-public-api 0.50-0.52 (its README compatibility table). Bump both pins
# together and re-run tools/refactor/test_public_api_image.sh. The same nightly feeds
# tools/guards/clippy-sets.sh (generated clippy blocks, PS-771), which reads the rustdoc
# JSON of std, core and alloc from the `rust-docs-json` component; the guard
# (`just guards`) fails when this date and the date in clippy-bans.toml differ.
ARG NIGHTLY=nightly-2026-10-01
ARG CARGO_PUBLIC_API=0.52.0
USER root
# cargo-public-api always runs `cargo +nightly`, and rustup refuses to link a custom toolchain
# under that name, so the pinned nightly's directory is also exposed as the `nightly` one.
# The nine triples of the cross-target matrix (spike G1 rustdoc 7.2, tools/guards/src/generated/triples.rs):
# clippy-sets documents the dependencies of every block for each of them, offline, so the image
# holds their rust-std. The guard fails when one of them is missing here.
RUN rustup toolchain install "${NIGHTLY}" --profile minimal --component rust-docs-json \
      --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu \
      --target x86_64-pc-windows-msvc --target aarch64-pc-windows-msvc \
      --target x86_64-apple-darwin --target aarch64-apple-darwin \
      --target aarch64-linux-android --target aarch64-apple-ios --target wasm32-unknown-unknown \
 && cd /usr/local/rustup/toolchains \
 && pinned="$(ls -d "${NIGHTLY}"-*)" \
 && ln -s "${pinned}" "nightly-${pinned#"${NIGHTLY}"-}" \
 && cargo +nightly --version \
 && chmod -R a+rX /usr/local/rustup
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo install --locked "cargo-public-api@${CARGO_PUBLIC_API}"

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
# together and re-run tools/refactor/test_public_api_image.sh.
ARG NIGHTLY=nightly-2026-10-01
ARG CARGO_PUBLIC_API=0.52.0
USER root
# cargo-public-api always runs `cargo +nightly`, and rustup refuses to link a custom toolchain
# under that name, so the pinned nightly's directory is also exposed as the `nightly` one.
RUN rustup toolchain install "${NIGHTLY}" --profile minimal \
 && cd /usr/local/rustup/toolchains \
 && pinned="$(ls -d "${NIGHTLY}"-*)" \
 && ln -s "${pinned}" "nightly-${pinned#"${NIGHTLY}"-}" \
 && cargo +nightly --version \
 && chmod -R a+rX /usr/local/rustup
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo install --locked "cargo-public-api@${CARGO_PUBLIC_API}"

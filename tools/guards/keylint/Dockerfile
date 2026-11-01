# SPDX-License-Identifier: AGPL-3.0-only
# Derived analysis image of the key-type lint driver (PS-796, SL-PS799 follow-up 3). It adds, on top of
# the pinned ./dev toolchain image, the pinned analysis nightly of tools/refactor/Dockerfile together
# with the components a rustc driver needs and the plain nightly image lacks: `rustc-dev` (the
# compiler crates behind `#![feature(rustc_private)]`), `llvm-tools`, and `clippy` (the driver is linted
# with the compiler it is built with). Products never use it: they
# build on the stable toolchain of the base image; this image only runs `tools/guards/keylint`.
# Built only by tools/guards/keylint/image.sh, which passes BASE=$(./dev @image) and the pin of pin.env.
ARG BASE
FROM ${BASE}

ARG NIGHTLY
ARG RUSTC_COMMIT
USER root
# The host triple (the driver analyses on it) and `wasm32-unknown-unknown`: the suppression-site rule
# (PS-833, A10) also runs the driver over pigeon-platform on that target, because code under
# `cfg(target_arch = "wasm32")` exists only in that run. The result must report the pinned commit,
# or the build stops here instead of later in `just guards`.
RUN test -n "${NIGHTLY}" && test -n "${RUSTC_COMMIT}" \
 && rustup toolchain install "${NIGHTLY}" --profile minimal --component rustc-dev --component llvm-tools --component clippy --target wasm32-unknown-unknown \
 && rustc "+${NIGHTLY}" -vV | grep -qx "commit-hash: ${RUSTC_COMMIT}" \
 && rustup "+${NIGHTLY}" component list --installed | grep -q '^rustc-dev' \
 && rustup "+${NIGHTLY}" component list --installed | grep -q '^llvm-tools' \
 && rustup "+${NIGHTLY}" component list --installed | grep -q '^clippy' \
 && rustup "+${NIGHTLY}" target list --installed | grep -qx 'wasm32-unknown-unknown' \
 && chmod -R a+rX /usr/local/rustup

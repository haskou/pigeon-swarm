# SPDX-License-Identifier: AGPL-3.0-only
# The fuzz-run image (docs/security/fuzzing.md, "Running"): the ./dev toolchain image plus cargo-fuzz,
# built and used by tools/dev/fuzz/run.sh on the host only. Stable toolchain, no nightly, no sanitizer:
# the targets run with `--sanitizer none --debug-assertions`. The one fetch is the cargo-fuzz install
# from crates.io at the exact version, from its own lockfile (ADR 0004, fetch row of the fuzz image).
ARG BASE
FROM ${BASE}
# The base image sets CARGO_TARGET_DIR=/target and a layer must not carry it: the install builds in its
# own folder and removes it in the same RUN (same pattern as the wasm-bindgen-cli RUN of
# tools/dev/wasm/Dockerfile), so /target stays empty and keeps the mode of the base image.
RUN CARGO_TARGET_DIR=/tmp/cargo-fuzz-build \
    cargo install --locked cargo-fuzz@0.13.2 --root /usr/local \
    && rm -rf /tmp/cargo-fuzz-build \
    && cargo fuzz --version
# /fuzz-out is the mount point of the output volume. Docker copies the mode of a mount point into a volume
# that is empty when mounted, so a fresh `pigeon-fuzz-out` is writable by the run user, the host user,
# unknown at build time. Without the folder a new volume is root-owned 0755 and the run user cannot
# create its target folder (PS-1011). A root-owned volume that is not empty keeps its owner and is
# refused by run.sh, which names the fix. A layer of its own: the cargo-fuzz layer above stays cached.
RUN mkdir -m 1777 /fuzz-out

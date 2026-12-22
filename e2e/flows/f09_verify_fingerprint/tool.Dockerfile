# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# SPDX-License-Identifier: AGPL-3.0-only
# Test tool image of flow F09: the example
# `crates/libp2p-client/examples/f09_conflicting_identity.rs`, which signs records with the
# `test-support` signers of `pigeon-crypto` and stands in for a hostile node. This
# image is NEVER a product image: it is built only by
# e2e/flows/f09_verify_fingerprint/run.sh, it is not in the scan list of
# tools/dev/product-artifact-check.sh (that list is the node and the cli
# Dockerfiles), it builds with plain `cargo` and not through that checker (which
# would refuse the `test-support` symbols).
# It starts from the `builder` stage of e2e/cli/Dockerfile (BUILDER_IMAGE, tagged by the
# runner), after that stage has copied the cli binary out, and runs its own cargo call
# there: the dependency crates of the cli build are reused, `test-support` is compiled
# into this image only, and the cli image is built from its own stage and never sees it.
# The cache mounts are those of the cli build (content-keyed downloads); there is no
# target cache mount, so the build compiles from the tree it is given.
# The build context is the repo root:
#
#   docker build -f e2e/cli/Dockerfile --target builder -t pigeon-f09-tool:builder .
#   docker build -f e2e/flows/f09_verify_fingerprint/tool.Dockerfile \
#     --build-arg BUILDER_IMAGE=pigeon-f09-tool:builder -t pigeon-f09-tool:e2e .

ARG BUILDER_IMAGE
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

FROM ${BUILDER_IMAGE} AS builder

RUN --mount=type=cache,target=/usr/local/cargo/registry,id=pigeon-cli-registry \
    --mount=type=cache,target=/usr/local/cargo/git,id=pigeon-cli-git \
    cargo build --locked --release -p pigeon-libp2p-client --example f09_conflicting_identity \
 && install -D -m 0755 target/release/examples/f09_conflicting_identity /out/f09-tool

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

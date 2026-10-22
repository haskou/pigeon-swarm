# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# SPDX-License-Identifier: AGPL-3.0-only
# e2e-only: the node image with its entrypoint swapped for `pigeon-idle`
# (see idle.rs), used while `pigeon-node` is still the empty placeholder.
# Built by e2e/harness/run.sh; never shipped.
ARG NODE_IMAGE
ARG RUST_IMAGE=rust:1.99.1-bookworm@sha256:48b7f435b8fc6378ce43b44f15e3a47fd8919b2825f835c39bd4bd3da50af5b8

FROM ${RUST_IMAGE} AS build
COPY idle.rs /idle.rs
RUN rustc -O --edition 2021 -o /pigeon-idle /idle.rs

FROM ${NODE_IMAGE}
COPY --from=build /pigeon-idle /usr/local/bin/pigeon-idle
ENTRYPOINT ["/usr/local/bin/pigeon-idle"]
HEALTHCHECK --interval=2s --timeout=3s --start-period=2s --retries=5 \
  CMD ["/usr/local/bin/pigeon-idle", "--healthy"]

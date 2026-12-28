# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# SPDX-License-Identifier: AGPL-3.0-only
# e2e-only relay of a platform run (e2e/README.md, "Platform run"). Same base and
# the same pinning as e2e/tcpdump/Dockerfile: the base by index digest
# (alpine 3.23.7, resolved 2026-10-22), socat by exact apk version. If Alpine drops
# that apk version, bump both the digest and the version:
#   docker buildx imagetools inspect alpine:3.23
#   docker run --rm alpine:3.23 sh -c 'apk update >/dev/null; apk policy socat'
#
# The image also serves as the probe tool of `run.sh check` (socat, and the busybox
# netstat, ip and timeout): the probes run it with another entrypoint, so the
# runs use one reviewed image and nothing else is pulled.
FROM alpine:3.23@sha256:21f3e19bafab57a9ff7aa9dd571dac72f868370472c10f450cc0416cc1aca553

RUN apk add --no-cache socat=1.8.1.3-r0

COPY --chmod=0755 relay.sh /usr/local/bin/relay.sh
# uid 65532, no shell login, nothing writable: compose sets read_only, cap_drop ALL,
# no-new-privileges, pids and memory limits.
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/relay.sh"]
CMD ["serve"]

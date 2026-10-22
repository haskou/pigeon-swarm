# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# SPDX-License-Identifier: AGPL-3.0-only
# e2e-only packet-capture sidecar. Base pinned by index digest
# (alpine 3.23.7, resolved 2026-10-22); tcpdump pinned by exact apk version.
# If Alpine drops that apk version, bump both the digest and the version:
#   docker buildx imagetools inspect alpine:3.23
#   docker run --rm alpine:3.23 sh -c 'apk update >/dev/null; apk policy tcpdump'
FROM alpine:3.23@sha256:21f3e19bafab57a9ff7aa9dd571dac72f868370472c10f450cc0416cc1aca553

RUN apk add --no-cache tcpdump=4.99.5-r1 \
 && install -d -m 0755 -o 65534 -g 65534 /artifacts

COPY capture.sh /usr/local/bin/capture.sh
ENTRYPOINT ["/usr/local/bin/capture.sh"]
HEALTHCHECK --interval=1s --timeout=2s --retries=30 \
  CMD ["test", "-s", "/artifacts/capture.pcap"]

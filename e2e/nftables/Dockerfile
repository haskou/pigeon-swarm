# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# SPDX-License-Identifier: AGPL-3.0-only
# e2e-only sidecar of harness/quic_filter.sh: it loads a firewall rule into the
# network namespace it runs in and sends packets to the QUIC port there. Base pinned
# by index digest (alpine 3.23.7), packages by exact apk version. If Alpine drops one:
#   docker run --rm alpine:3.23 sh -c 'apk update >/dev/null; apk policy nftables python3 ethtool iproute2'
FROM alpine:3.23@sha256:21f3e19bafab57a9ff7aa9dd571dac72f868370472c10f450cc0416cc1aca553

RUN apk add --no-cache nftables=1.1.5-r2 python3=3.12.16-r0 ethtool=6.15-r0 iproute2=6.17.0-r0

COPY quic_packets.py /usr/local/bin/quic_packets.py
ENTRYPOINT ["sleep", "infinity"]

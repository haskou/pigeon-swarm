#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Capture every packet that any container sends on the e2e network into
# /artifacts/capture.pcap.
#
# Why `-i any`: this runs in the Docker VM's network namespace
# (network_mode: host). Capturing on the bridge itself misses unicast frames
# forwarded between ports, but every container's veth sees its own traffic.
# `any` therefore records each frame twice (leaving the sender's veth, entering
# the receiver's veth); duplicates are harmless for a byte scan. Do not add
# `-Q in`: on Docker Desktop's VM it dropped the unicast TCP frames. The BPF
# filter keeps only the e2e subnet (fixed in compose.yml), so other containers
# on the VM do not leak into the artifact.
# -U flushes every packet, so the file is complete when the harness sends
# SIGINT. tcpdump drops to `nobody` right after opening the interfaces (needs
# SETUID/SETGID; nothing else survives) and /artifacts is owned by nobody.
set -eu
subnet="${CAPTURE_SUBNET:?CAPTURE_SUBNET not set}"
echo "capture: any net $subnet -> /artifacts/capture.pcap" >&2
exec tcpdump -i any -n -U -s 0 -Z nobody -w /artifacts/capture.pcap "net $subnet"

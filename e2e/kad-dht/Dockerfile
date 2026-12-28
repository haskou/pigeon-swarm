# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# SPDX-License-Identifier: AGPL-3.0-only
# e2e-only: the Kademlia server that stands in for the public Amino DHT
# (go-libp2p-kad-dht in server mode with its default validator), `put-check`,
# the client that proves what the server refuses, and `pq-peer`, the peer of flow
# F35. Built by e2e/harness/run.sh and by e2e/flows/_m2_common/topology.sh from this
# folder; never shipped:
#
#   docker build -t pigeon-e2e-kad-dht:e2e e2e/kad-dht
#
# Both base images are pinned by index digest. The Go modules are downloaded at
# image build only, as the node image downloads its crates: go.sum pins every
# module hash, GOFLAGS=-mod=readonly refuses a build that would change go.mod or
# go.sum, and GOSUMDB (the default, sum.golang.org) verifies each module the first
# time it is fetched. A container never downloads anything.
# To bump a base: `docker buildx imagetools inspect <image:tag>` and change the
# digest here.

ARG GO_IMAGE=golang:1.26-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

FROM ${GO_IMAGE} AS build
ENV GOFLAGS=-mod=readonly GOSUMDB=sum.golang.org GOTOOLCHAIN=local CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -trimpath -o /out/kad-dht . \
 && go build -trimpath -o /out/put-check ./put-check \
 && go build -trimpath -o /out/pq-peer ./pq-peer \
 && mkdir /out/data

FROM ${RUNTIME_IMAGE} AS runtime
LABEL org.opencontainers.image.title="pigeon-e2e-kad-dht" \
      org.opencontainers.image.description="e2e Kademlia server imitating an Amino server" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=build /out/kad-dht /usr/local/bin/kad-dht
COPY --from=build /out/put-check /usr/local/bin/put-check
COPY --from=build /out/pq-peer /usr/local/bin/pq-peer
# The server keeps no data. /data is the one writable mount of every e2e container
# (the harness checks that shape for all of them) and stays empty.
COPY --from=build --chown=65532:65532 --chmod=0700 /out/data /data

# The unprivileged user of the distroless `nonroot` variant, numeric on purpose.
USER 65532:65532
WORKDIR /data
# Peer identity: the fixed test key of testid, so the PeerId is a constant.
# GOMEMLIMIT keeps the Go heap well inside the 256 MiB the harness gives a container.
ENV GOMEMLIMIT=160MiB
VOLUME ["/data"]
EXPOSE 4001
HEALTHCHECK --interval=3s --timeout=5s --start-period=20s --start-interval=1s --retries=3 \
  CMD ["/usr/local/bin/kad-dht","health"]
ENTRYPOINT ["/usr/local/bin/kad-dht"]

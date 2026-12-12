# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# The fixed identity and image of the e2e Kademlia server (e2e/kad-dht), sourced by
# e2e/harness/run.sh and by e2e/flows/_m2_common/topology.sh. The server prints no
# LISTEN line, so its address is built from this constant, never read from its log.
# The PeerId is that of the key derived in testid/testid.go; put-check
# refuses a server whose handshake authenticates another one, so a stale value
# fails the harness. e2e/README.md ("The Kademlia server") states the same value.
# POSIX sh only.

E2E_DHT_PEER_ID=12D3KooWG6D6aWtkqjq5KsUr6tDwqdApSUqjsmBrMRDz8DJDaZsv
E2E_DHT_PORT=4001
E2E_DHT_IMAGE=${E2E_DHT_IMAGE:-pigeon-e2e-kad-dht:e2e}

# dht_multiaddr <ipv4 address>: the address the nodes dial (PIGEON_PEERS).
dht_multiaddr() {
  echo "/ip4/$1/tcp/$E2E_DHT_PORT/p2p/$E2E_DHT_PEER_ID"
}

// SPDX-License-Identifier: AGPL-3.0-only

// Package testid holds the fixed identity of the e2e Kademlia server.
//
// The identity is a test value derived from a public label, so the PeerId is a
// constant that e2e/kad-dht/identity.sh and e2e/README.md state and the harness
// uses to build the address of the server. It protects nothing: the server
// holds no data and lives on an internal network.
package testid

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

// seedLabel is hashed with SHA-256 into the Ed25519 seed of the server.
const seedLabel = "pigeon-e2e kad-dht test identity v1"

// ListenPort is the TCP port of the server, the port of every e2e node.
const ListenPort = 4001

// PrivateKey returns the fixed Ed25519 key of the server.
func PrivateKey() (crypto.PrivKey, error) {
	seed := sha256.Sum256([]byte(seedLabel))
	key, err := crypto.UnmarshalEd25519PrivateKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		return nil, fmt.Errorf("fixed identity: %w", err)
	}
	return key, nil
}

// PeerID returns the PeerId of the fixed identity.
func PeerID() (peer.ID, error) {
	key, err := PrivateKey()
	if err != nil {
		return "", err
	}
	id, err := peer.IDFromPrivateKey(key)
	if err != nil {
		return "", fmt.Errorf("fixed identity: %w", err)
	}
	return id, nil
}

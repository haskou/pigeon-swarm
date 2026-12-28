// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the client peer key bans (ADR 0018 section 8, row O3): the calls that reuse
//! the key of a connection, build it from bytes, or hand its private bytes out.
//!
//! Each method is reached in the ways a ban could be walked around: through the imported type, by
//! its full path, and as a function value. The last two functions move private bytes with trait
//! conversions alone, which only the bans on the two inner types see. `client_key_bans` runs clippy
//! on this example with the configuration of each guarded crate and counts the errors. The example
//! needs the `lint-negative-controls` feature, so no product build holds it.

use libp2p::{
    SwarmBuilder,
    identity::{Keypair, ed25519},
};

type KeypairAlias = Keypair;

fn reused(key: &Keypair) {
    let _ = SwarmBuilder::with_existing_identity(key.clone());
    let _ = libp2p::SwarmBuilder::with_existing_identity(key.clone());
    let _ = SwarmBuilder::with_existing_identity;
}

fn from_bytes() {
    let _ = Keypair::ed25519_from_bytes([7; 32]);
    let _ = libp2p::identity::Keypair::ed25519_from_bytes([7; 32]);
    let _: fn([u8; 32]) -> _ = KeypairAlias::ed25519_from_bytes;
}

fn from_protobuf(bytes: &[u8]) {
    let _ = Keypair::from_protobuf_encoding(bytes);
    let _ = libp2p::identity::Keypair::from_protobuf_encoding(bytes);
    let _ = KeypairAlias::from_protobuf_encoding;
}

fn to_protobuf(key: &Keypair) {
    let _ = key.to_protobuf_encoding();
    let _ = libp2p::identity::Keypair::to_protobuf_encoding(key);
    let _ = KeypairAlias::to_protobuf_encoding;
}

fn into_inner(key: &Keypair) {
    let _ = key.clone().try_into_ed25519();
    let _ = libp2p::identity::Keypair::try_into_ed25519(key.clone());
    let _ = KeypairAlias::try_into_ed25519;
}

fn derived(key: &Keypair) {
    let _ = key.derive_secret(b"domain");
    let _ = libp2p::identity::Keypair::derive_secret(key, b"domain");
    let _ = KeypairAlias::derive_secret;
}

fn inner_pair(bytes: &mut [u8]) {
    let _ = ed25519::Keypair::try_from_bytes(bytes);
    let _ = ed25519::Keypair::to_bytes;
    let _ = ed25519::Keypair::secret;
}

fn inner_secret() {
    let _ = ed25519::SecretKey::try_from_bytes([7; 32]);
}

fn exported_by_conversions(key: Keypair) -> Vec<u8> {
    let pair: Result<ed25519::Keypair, _> = key.try_into();
    pair.map_or_else(
        |_| Vec::new(),
        |pair| ed25519::SecretKey::from(pair).as_ref().to_vec(),
    )
}

/// The functions above are never called: clippy judges the paths, and a build
/// of the example runs nothing.
fn main() {}

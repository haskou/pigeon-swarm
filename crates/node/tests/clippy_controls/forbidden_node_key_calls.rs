// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the libp2p key entries in `clippy.toml` (ADR 0031 section 5.5
//! requirement 4): the calls that draw a key from libp2p's own generator or hand the private
//! key out in a plain buffer.
//!
//! Each function reaches an entry in three ways a ban could be walked around: a call through
//! the imported type, the fully qualified path, and a function value through a type alias.
//! `key_call_bans` runs clippy on this example and counts one error per use. The example is
//! never built into a product: it needs the `lint-negative-controls` feature, and Cargo
//! registers it by path (`Cargo.toml`).

use libp2p::identity::{Keypair, ed25519};

type KeypairAlias = Keypair;
type PairAlias = ed25519::Keypair;

fn generate() {
    let _ = Keypair::generate_ed25519();
    let _ = libp2p::identity::Keypair::generate_ed25519();
    let _ = KeypairAlias::generate_ed25519;
}

fn protobuf(key: &Keypair) {
    let _ = key.to_protobuf_encoding();
    let _ = libp2p::identity::Keypair::to_protobuf_encoding(key);
    let _ = KeypairAlias::to_protobuf_encoding;
}

fn into_ed25519(key: Keypair) {
    let _ = key.try_into_ed25519();
    let _ = libp2p::identity::Keypair::try_into_ed25519;
    let _ = KeypairAlias::try_into_ed25519;
}

fn derive(key: &Keypair) {
    let _ = key.derive_secret(b"domain");
    let _ = libp2p::identity::Keypair::derive_secret(key, b"domain");
    let _ = KeypairAlias::derive_secret;
}

fn pair_bytes(pair: &ed25519::Keypair) {
    let _ = pair.to_bytes();
    let _ = libp2p::identity::ed25519::Keypair::to_bytes(pair);
    let _ = PairAlias::to_bytes;
}

fn pair_secret(pair: &ed25519::Keypair) {
    let _ = pair.secret();
    let _ = libp2p::identity::ed25519::Keypair::secret(pair);
    let _ = PairAlias::secret;
}

/// The functions above are never called: clippy judges the paths, and a build
/// of the example runs nothing.
fn main() {}

// SPDX-License-Identifier: AGPL-3.0-only
//! The key module of the fixture: three key types, an alias, an error, a trait with an associated key type.

/// A public key.
pub struct PublicKey(pub u8);
/// A private key.
pub struct PrivateKey(pub u8);
/// A key pair with public fields.
pub struct KeyPair {
    /// The public half.
    pub public_key: PublicKey,
    /// The private half.
    pub private_key: PrivateKey,
}
/// An error, not a key type.
pub struct CurveError;
/// An alias of a key type.
pub type CompressedKey = PublicKey;

/// A holder of a key of an associated type.
pub trait Sealed {
    /// The key it holds.
    type PublicKey;
}

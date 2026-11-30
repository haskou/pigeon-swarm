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

/// A free function that builds a key.
#[must_use]
pub fn derive(seed: u8) -> PublicKey {
    PublicKey(seed)
}

impl PublicKey {
    /// The bytes of the key.
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        vec![self.0]
    }
}

impl PrivateKey {
    /// The public half of the key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0)
    }
}

impl TryFrom<&[u8]> for PublicKey {
    type Error = CurveError;

    fn try_from(bytes: &[u8]) -> Result<Self, CurveError> {
        bytes.first().map(|byte| Self(*byte)).ok_or(CurveError)
    }
}

/// A holder of a key of an associated type.
pub trait Sealed {
    /// The key it holds.
    type PublicKey;
    /// The key.
    fn key(&self) -> Self::PublicKey;
}

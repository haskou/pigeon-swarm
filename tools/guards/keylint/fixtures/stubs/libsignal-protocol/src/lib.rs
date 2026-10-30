// SPDX-License-Identifier: AGPL-3.0-only
//! Stand-in for the key types of libsignal-protocol used by the key-type lint fixtures.

pub use identity_key::{IdentityKey, IdentityKeyPair};
pub use libsignal_core::curve;

/// Identity keys, defined here and re-exported at the root like the real crate does.
pub mod identity_key {
    use libsignal_core::curve::{KeyPair, PublicKey};

    /// Stand-in for the identity key.
    #[derive(Clone, Debug)]
    pub struct IdentityKey(pub PublicKey);

    /// Stand-in for the identity key pair.
    #[derive(Clone, Debug)]
    pub struct IdentityKeyPair(pub KeyPair);
}

/// Kyber keys: one generic key type with kind markers, as in the real crate.
pub mod kem {
    use std::marker::PhantomData;

    /// Marker of public keys.
    #[derive(Clone, Copy, Debug)]
    pub struct Public;

    /// Marker of secret keys.
    #[derive(Clone, Copy, Debug)]
    pub struct Secret;

    /// Stand-in for the generic key.
    #[derive(Clone, Debug)]
    pub struct Key<Kind> {
        /// The key bytes.
        pub bytes: Vec<u8>,
        kind: PhantomData<Kind>,
    }

    /// Stand-in for the public alias.
    pub type PublicKey = Key<Public>;

    /// Stand-in for the secret alias.
    pub type SecretKey = Key<Secret>;

    /// Stand-in for the key pair.
    #[derive(Clone, Debug)]
    pub struct KeyPair {
        /// The public half.
        pub public_key: PublicKey,
        /// The secret half.
        pub secret_key: SecretKey,
    }

    impl<Kind> Key<Kind> {
        /// Stand-in for the constructor.
        #[must_use]
        pub fn new(bytes: Vec<u8>) -> Self {
            Self { bytes, kind: PhantomData }
        }
    }

    impl<Kind> TryFrom<&[u8]> for Key<Kind> {
        type Error = ();

        fn try_from(bytes: &[u8]) -> Result<Self, ()> {
            Ok(Self::new(bytes.to_vec()))
        }
    }
}

/// A container whose getters hand out keys.
pub struct PreKeyBundle {
    identity_key: IdentityKey,
}

impl PreKeyBundle {
    /// Stand-in for the constructor.
    #[must_use]
    pub fn new(identity_key: IdentityKey) -> Self {
        Self { identity_key }
    }

    /// Stand-in for the getter whose result is a key reference.
    #[must_use]
    pub fn identity_key(&self) -> &IdentityKey {
        &self.identity_key
    }
}

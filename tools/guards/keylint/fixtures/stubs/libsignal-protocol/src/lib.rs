// SPDX-License-Identifier: AGPL-3.0-only
//! Stand-in for the key types of libsignal-protocol used by the suppressions fixture.

pub use identity_key::{IdentityKey, IdentityKeyPair};
pub use libsignal_core::curve::{self, KeyPair};

/// Why an identity key could not be built (`libsignal_protocol::SignalProtocolError`).
#[derive(Debug)]
pub struct SignalProtocolError;

/// Identity keys, defined here and re-exported at the root like the real crate does.
///
/// The conversions below carry the heads of libsignal b2a5c30 `rust/protocol/src/identity_key.rs`.
pub mod identity_key {
    use super::SignalProtocolError;
    use libsignal_core::curve::{KeyPair, PrivateKey, PublicKey};

    /// Stand-in for the identity key.
    #[derive(Clone, Debug)]
    pub struct IdentityKey(pub PublicKey);

    /// Stand-in for the identity key pair.
    #[derive(Clone, Debug)]
    pub struct IdentityKeyPair(pub KeyPair);

    /// Same head as `impl TryFrom<&[u8]> for IdentityKey` in libsignal.
    impl TryFrom<&[u8]> for IdentityKey {
        type Error = SignalProtocolError;

        fn try_from(value: &[u8]) -> Result<Self, SignalProtocolError> {
            PublicKey::try_from(value)
                .map(Self)
                .map_err(|_| SignalProtocolError)
        }
    }

    /// libsignal derives this one: `#[derive(derive_more::From)]` on `IdentityKey`, so an `impl` grep
    /// misses it.
    impl From<PublicKey> for IdentityKey {
        fn from(public_key: PublicKey) -> Self {
            Self(public_key)
        }
    }

    /// libsignal derives this one: `#[derive(derive_more::Into)]` on `IdentityKey`.
    impl From<IdentityKey> for PublicKey {
        fn from(identity_key: IdentityKey) -> Self {
            identity_key.0
        }
    }

    /// Same head as `impl TryFrom<&[u8]> for IdentityKeyPair` in libsignal.
    impl TryFrom<&[u8]> for IdentityKeyPair {
        type Error = SignalProtocolError;

        fn try_from(value: &[u8]) -> Result<Self, SignalProtocolError> {
            let private_key = PrivateKey::try_from(value).map_err(|_| SignalProtocolError)?;
            KeyPair::try_from(private_key)
                .map(Self)
                .map_err(|_| SignalProtocolError)
        }
    }

    /// Same head as `impl TryFrom<PrivateKey> for IdentityKeyPair` in libsignal.
    impl TryFrom<PrivateKey> for IdentityKeyPair {
        type Error = SignalProtocolError;

        fn try_from(private_key: PrivateKey) -> Result<Self, SignalProtocolError> {
            KeyPair::try_from(private_key)
                .map(Self)
                .map_err(|_| SignalProtocolError)
        }
    }

    /// Same head as `impl From<KeyPair> for IdentityKeyPair` in libsignal.
    impl From<KeyPair> for IdentityKeyPair {
        fn from(value: KeyPair) -> Self {
            Self(value)
        }
    }

    /// Same head as `impl From<IdentityKeyPair> for KeyPair` in libsignal.
    impl From<IdentityKeyPair> for KeyPair {
        fn from(value: IdentityKeyPair) -> Self {
            value.0
        }
    }
}

/// Kyber keys: one generic key type with kind markers, as in the real crate.
pub mod kem {
    use std::marker::PhantomData;

    /// Marker of public keys.
    #[derive(Clone, Copy, Debug)]
    pub struct Public;

    /// Stand-in for the generic key.
    #[derive(Clone, Debug)]
    pub struct Key<Kind> {
        /// The key bytes.
        pub bytes: Vec<u8>,
        kind: PhantomData<Kind>,
    }

    /// Stand-in for the public alias.
    pub type PublicKey = Key<Public>;

    impl<Kind> Key<Kind> {
        /// Stand-in for the constructor.
        #[must_use]
        pub fn new(bytes: Vec<u8>) -> Self {
            Self {
                bytes,
                kind: PhantomData,
            }
        }
    }

    impl<Kind> TryFrom<&[u8]> for Key<Kind> {
        type Error = ();

        fn try_from(bytes: &[u8]) -> Result<Self, ()> {
            Ok(Self::new(bytes.to_vec()))
        }
    }
}

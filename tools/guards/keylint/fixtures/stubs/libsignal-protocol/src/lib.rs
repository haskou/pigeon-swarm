// SPDX-License-Identifier: AGPL-3.0-only
//! Stand-in for the key types of libsignal-protocol used by the key-type lint fixtures.

pub use identity_key::{IdentityKey, IdentityKeyPair};
pub use libsignal_core::curve::{self, KeyPair};

/// Why an identity key could not be built (`libsignal_protocol::SignalProtocolError`).
#[derive(Debug)]
pub struct SignalProtocolError;

/// Identity keys, defined here and re-exported at the root like the real crate does.
///
/// The conversions below carry the heads of libsignal b2a5c30 `rust/protocol/src/identity_key.rs`: the
/// key-conversion cases of the violations fixture (PS-447) call each of them.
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
            PublicKey::try_from(value).map(Self).map_err(|_| SignalProtocolError)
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
            KeyPair::try_from(private_key).map(Self).map_err(|_| SignalProtocolError)
        }
    }

    /// Same head as `impl TryFrom<PrivateKey> for IdentityKeyPair` in libsignal.
    impl TryFrom<PrivateKey> for IdentityKeyPair {
        type Error = SignalProtocolError;

        fn try_from(private_key: PrivateKey) -> Result<Self, SignalProtocolError> {
            KeyPair::try_from(private_key).map(Self).map_err(|_| SignalProtocolError)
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

/// Stand-in for `libsignal_core::DeviceId`, re-exported at the root: a number of 1 to 127.
#[derive(Clone, Copy, Debug)]
pub struct DeviceId(pub u8);

/// Why a device id could not be built (`libsignal_core::InvalidDeviceId`).
#[derive(Debug)]
pub struct InvalidDeviceId;

impl TryFrom<u8> for DeviceId {
    type Error = InvalidDeviceId;

    fn try_from(value: u8) -> Result<Self, InvalidDeviceId> {
        if (1..=127).contains(&value) { Ok(Self(value)) } else { Err(InvalidDeviceId) }
    }
}

/// Stand-in for the identifier of a one-time prekey (`From<u32>`, as in libsignal).
#[derive(Clone, Copy, Debug)]
pub struct PreKeyId(pub u32);

/// Stand-in for the identifier of a signed prekey.
#[derive(Clone, Copy, Debug)]
pub struct SignedPreKeyId(pub u32);

/// Stand-in for the identifier of a Kyber prekey.
#[derive(Clone, Copy, Debug)]
pub struct KyberPreKeyId(pub u32);

impl From<u32> for PreKeyId {
    fn from(value: u32) -> Self { Self(value) }
}

impl From<u32> for SignedPreKeyId {
    fn from(value: u32) -> Self { Self(value) }
}

impl From<u32> for KyberPreKeyId {
    fn from(value: u32) -> Self { Self(value) }
}

/// The builder of a bundle: the 11 fields and field types of libsignal b2a5c30
/// `rust/protocol/src/state/bundle.rs`, re-exported at the root.
pub struct PreKeyBundleContent {
    pub registration_id: Option<u32>,
    pub device_id: Option<DeviceId>,
    pub pre_key_id: Option<PreKeyId>,
    pub pre_key_public: Option<libsignal_core::curve::PublicKey>,
    pub signed_pre_key_id: Option<SignedPreKeyId>,
    pub signed_pre_key_public: Option<libsignal_core::curve::PublicKey>,
    pub signed_pre_key_signature: Option<Vec<u8>>,
    pub identity_key: Option<IdentityKey>,
    pub kyber_pre_key_id: Option<KyberPreKeyId>,
    pub kyber_pre_key_public: Option<kem::PublicKey>,
    pub kyber_pre_key_signature: Option<Vec<u8>>,
}

/// Same head as `impl TryFrom<PreKeyBundleContent> for PreKeyBundle` in libsignal: the builder is validated here,
/// so a bundle comes out of fields the compiler inferred.
impl TryFrom<PreKeyBundleContent> for PreKeyBundle {
    type Error = SignalProtocolError;

    fn try_from(content: PreKeyBundleContent) -> Result<Self, SignalProtocolError> {
        content.identity_key.map(Self::new).ok_or(SignalProtocolError)
    }
}

/// The session entry point of libsignal, `process_prekey_bundle`, with the one parameter a key can travel in
/// (`&PreKeyBundle`); the address, store, clock and generator parameters are left out.
///
/// # Errors
/// Never in the stand-in.
pub fn process_prekey_bundle(bundle: &PreKeyBundle) -> Result<(), SignalProtocolError> {
    if bundle.identity_key().0.0.is_empty() { Err(SignalProtocolError) } else { Ok(()) }
}

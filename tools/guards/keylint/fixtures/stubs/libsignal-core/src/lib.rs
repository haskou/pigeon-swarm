// SPDX-License-Identifier: AGPL-3.0-only
//! Stand-in for the key types of libsignal-core used by the key-type lint fixtures.

/// Curve25519 keys as libsignal-core names them.
pub mod curve {
    /// Why a key could not be built.
    #[derive(Debug)]
    pub struct BadKey;

    /// Stand-in for the public key.
    #[derive(Clone, Debug)]
    pub struct PublicKey(pub [u8; 33]);

    /// Stand-in for the private key.
    #[derive(Clone, Debug)]
    pub struct PrivateKey(pub [u8; 32]);

    /// Stand-in for the key pair.
    #[derive(Clone, Debug)]
    pub struct KeyPair {
        /// The public half.
        pub public_key: PublicKey,
        /// The private half.
        pub private_key: PrivateKey,
    }

    /// Not a type that can be held: an alias and a function, for the key-path controls.
    pub type KeyAlias = PublicKey;

    /// Not a type: a function named like a key constructor, for the key-path controls.
    #[must_use]
    pub fn generate() -> PublicKey {
        PublicKey([0; 33])
    }

    /// Not a key: the algorithm tag.
    #[derive(Clone, Copy, Debug)]
    pub enum KeyType {
        /// Curve25519.
        Djb,
    }

    impl PublicKey {
        /// Stand-in for the parser.
        ///
        /// # Errors
        /// Never in the stand-in.
        pub fn deserialize(bytes: &[u8]) -> Result<Self, BadKey> {
            bytes.try_into().map(Self).map_err(|_| BadKey)
        }

        /// Stand-in for the byte view.
        #[must_use]
        pub fn serialize(&self) -> Vec<u8> {
            self.0.to_vec()
        }
    }

    impl TryFrom<&[u8]> for PublicKey {
        type Error = BadKey;

        fn try_from(bytes: &[u8]) -> Result<Self, BadKey> {
            Self::deserialize(bytes)
        }
    }

    impl KeyPair {
        /// Stand-in for the constructor.
        #[must_use]
        pub fn new(public_key: PublicKey, private_key: PrivateKey) -> Self {
            Self { public_key, private_key }
        }
    }
}

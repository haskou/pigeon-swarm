// SPDX-License-Identifier: AGPL-3.0-only
//! Stub of `pigeon-crypto` for the fixture members `bans` (PS-774, PS-473), `new-device` (PS-778) and
//! `seed-bans` (PS-766): the path of `random::node_challenge_nonce`, with a fixed body (never run), the
//! path of `seed::Seed` with its two parsers, the paths of the two unsigned rebuilds of
//! `VerifiedDeviceList`, and the path of `ExportedSessionRecord::from_stored_bytes` (PS-881).

/// The random functions of the real crate that a ban entry names.
pub mod random {
    /// The challenge nonce draw of ADR 0013 row 12.
    #[must_use]
    pub fn node_challenge_nonce() -> [u8; 32] {
        [0; 32]
    }
}

/// The account seed paths that the new-device ban block (ADR 0004 section 12 decision 4) and the
/// seed bans of `pigeon-core` and `pigeon-sdk` (PS-766) name.
pub mod seed {
    /// The account seed; the stub has no content.
    pub struct Seed;

    /// Another spelling of [`Seed`], which the type row of the new-device block does not report: the
    /// planted calls of the two parsers name it, so each parser row is reported once on its own.
    pub type SeedSpelling = Seed;

    /// The error of a parse that refuses; the stub has no content.
    pub struct SeedError;

    impl Seed {
        /// The strict parse; the stub always refuses (never run).
        ///
        /// # Errors
        /// Always, the stub parses nothing.
        pub fn from_provisioning(_payload: &[u8]) -> Result<Self, SeedError> {
            Err(SeedError)
        }

        /// The typed parse; the stub always refuses (never run).
        ///
        /// # Errors
        /// Always, the stub parses nothing.
        pub fn parse_typed(_input: &str) -> Result<Self, SeedError> {
            Err(SeedError)
        }
    }
}

/// The device-list path of the two unsigned rebuilds that a ban entry names (PS-473).
pub mod identity_records {
    /// The device list module.
    pub mod device_list {
        /// The verified device list; the stub has no content.
        pub struct VerifiedDeviceList;

        impl VerifiedDeviceList {
            /// A list to call the rebuilds on.
            #[must_use]
            pub fn new() -> Self {
                Self
            }

            /// The tombstone rebuild; the stub returns the list unchanged (never run).
            #[must_use]
            pub fn with_trusted_revocations(&self, _revoked: &[u8]) -> Self {
                Self
            }

            /// The reload rebuild; the stub returns the list unchanged (never run).
            #[must_use]
            pub fn restricted_to_allowed_pairs(
                &self,
                _allowed: &[u8],
                _pinned: &[u8],
                _revoked: &[u8],
            ) -> Self {
                Self
            }
        }
    }
}

/// The session record path that the unchecked-bytes ban of the new-device block names (PS-881).
pub mod session {
    /// The record module.
    pub mod record {
        /// The exported session record; the stub has no content.
        pub struct ExportedSessionRecord;

        impl ExportedSessionRecord {
            /// A record from stored bytes, unchecked; the stub keeps nothing (never run).
            #[must_use]
            pub fn from_stored_bytes(_bytes: Vec<u8>) -> Self {
                Self
            }
        }
    }
}

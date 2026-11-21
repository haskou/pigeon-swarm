// SPDX-License-Identifier: AGPL-3.0-only
//! Stub of `pigeon-crypto` for the fixture members `bans` (PS-774, PS-473) and `new-device` (PS-778): the
//! path of `random::node_challenge_nonce`, with a fixed body (never run), the path of `seed::Seed`, a type
//! with no content, and the paths of the two unsigned rebuilds of `VerifiedDeviceList`.

/// The random functions of the real crate that a ban entry names.
pub mod random {
    /// The challenge nonce draw of ADR 0013 row 12.
    #[must_use]
    pub fn node_challenge_nonce() -> [u8; 32] {
        [0; 32]
    }
}

/// The account seed path that the new-device ban block names (ADR 0004 section 12 decision 4).
pub mod seed {
    /// The account seed; the stub has no content.
    pub struct Seed;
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

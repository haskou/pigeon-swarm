// SPDX-License-Identifier: AGPL-3.0-only
//! The fingerprint of a linking bundle (ADR 0025 §2.4):
//!
//! ```text
//! SHA-256("pigeon.linking-fingerprint.v1" || bundle (1881))
//! ```
//!
//! A hash prefix of 29 ASCII bytes over a fixed-length input, so one input has
//! one encoding. It pins the exact published bytes, signature included. The
//! code of the invitation carries it; the existing device compares it with
//! the fetched bundle before the three signature checks (a cheap byte
//! comparison), and then checks the derived `AccountId` too.

use pigeon_proto::mailbox_v1::limits::LINKING_BUNDLE_BYTES;
use sha2::{Digest as _, Sha256};

use super::error::LinkingBundleError;

/// Hash prefix of the fingerprint: 29 ASCII bytes, no NUL, no length prefix
/// (ADR 0025 §2.4, ADR 0001 \[A4\]).
const LINKING_FINGERPRINT_PREFIX: &[u8] = b"pigeon.linking-fingerprint.v1";

const _: () = assert!(LINKING_FINGERPRINT_PREFIX.len() == 29);

/// Length of a fingerprint: a full SHA-256 output.
pub const LINKING_FINGERPRINT_BYTES: usize = 32;

/// The fingerprint of one linking bundle. Public data; compare it with `==`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LinkingFingerprint([u8; LINKING_FINGERPRINT_BYTES]);

impl LinkingFingerprint {
    /// The fingerprint of the exact bundle bytes. Private to the bundle types:
    /// a caller asks the bundle for it.
    pub(super) fn of(bundle: &[u8; LINKING_BUNDLE_BYTES]) -> Self {
        #[cfg(feature = "test-support")]
        crate::work_count::record_hashed_bytes(LINKING_FINGERPRINT_PREFIX.len() + bundle.len());
        let mut hasher = Sha256::new();
        hasher.update(LINKING_FINGERPRINT_PREFIX);
        hasher.update(bundle);
        Self(hasher.finalize().into())
    }

    /// Reads the fingerprint of a code, received from outside.
    ///
    /// # Errors
    ///
    /// [`LinkingBundleError::Length`] unless the input is exactly 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LinkingBundleError> {
        <[u8; LINKING_FINGERPRINT_BYTES]>::try_from(bytes)
            .map(Self)
            .map_err(|_| LinkingBundleError::Length)
    }

    /// The 32 fingerprint bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; LINKING_FINGERPRINT_BYTES] {
        &self.0
    }
}

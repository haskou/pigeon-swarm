// SPDX-License-Identifier: AGPL-3.0-only
//! The fixed layout of `LinkingBundle` version 1 (ADR 0025 §2.2), its
//! structural checks, and the bytes that are signed (§2.3).
//!
//! Every integer is big-endian and the bundle is exactly 1 881 bytes, so one
//! bundle has one byte encoding. There is no `account_id` field: every reader
//! derives it from `identity_public_key`.
//!
//! | Offset | Bytes | Field |
//! |---|---|---|
//! | 0 | 1 | `version` (`0x01`) |
//! | 1 | 33 | `identity_public_key` |
//! | 34 | 33 | `device_auth_public_key` |
//! | 67 | 4 | `registration_id` (`1..=0x3FFC`) |
//! | 71 | 4 | `signed_prekey_id` |
//! | 75 | 33 | `signed_prekey` |
//! | 108 | 64 | `signed_prekey_signature` |
//! | 172 | 4 | `kyber_prekey_id` |
//! | 176 | 1 569 | `kyber_prekey` (type byte `0x0A`, ML-KEM-1024) |
//! | 1 745 | 64 | `kyber_prekey_signature` |
//! | 1 809 | 8 | `created_at_ms` |
//! | 1 817 | 64 | `bundle_signature` |

use std::fmt;

use pigeon_proto::directory::limits::ML_KEM_1024_KEY_TYPE as KYBER_KEY_TYPE;
use pigeon_proto::mailbox_v1::limits::{
    CURVE25519_KEY_TYPE as CURVE_KEY_TYPE, LINKING_BUNDLE_BYTES,
};

use super::error::LinkingBundleError;
use super::fingerprint::LinkingFingerprint;
use super::verified::CanonicalLinkingBundle;
use crate::bundle_wire::KYBER_PUBLIC_KEY_LEN as KYBER_KEY_LEN;
use crate::keys::{PUBLIC_KEY_LEN as CURVE_KEY_LEN, SIGNATURE_LEN};
use crate::registration_id::RegistrationId;

/// The only version of the bundle (ADR 0025 §2.2).
pub(super) const BUNDLE_VERSION: u8 = 0x01;
// The lengths and type bytes are the ones the rest of the crate and
// `pigeon-proto` already define (`keys`, `bundle_wire`, the directory and
// mailbox limits), imported above under the names of ADR 0025 §2.2, so they
// cannot diverge from them. The layout below is checked against the ADR's
// literal offsets. The Kyber type byte is not pinned here: the test
// `the_mlkem_key_type_byte_equals_libsignal_mlkem1024` of `keys::kem` ties it to
// libsignal's `KeyType::MLKEM1024`.
const _: () = assert!(CURVE_KEY_LEN == 33 && KYBER_KEY_LEN == 1569 && SIGNATURE_LEN == 64);
const _: () = assert!(CURVE_KEY_TYPE == 0x05);

const VERSION_AT: usize = 0;
const IDENTITY_AT: usize = VERSION_AT + 1;
const DEVICE_AT: usize = IDENTITY_AT + CURVE_KEY_LEN;
const REGISTRATION_ID_AT: usize = DEVICE_AT + CURVE_KEY_LEN;
const SIGNED_PREKEY_ID_AT: usize = REGISTRATION_ID_AT + 4;
const SIGNED_PREKEY_AT: usize = SIGNED_PREKEY_ID_AT + 4;
const SIGNED_PREKEY_SIGNATURE_AT: usize = SIGNED_PREKEY_AT + CURVE_KEY_LEN;
const KYBER_PREKEY_ID_AT: usize = SIGNED_PREKEY_SIGNATURE_AT + SIGNATURE_LEN;
const KYBER_PREKEY_AT: usize = KYBER_PREKEY_ID_AT + 4;
const KYBER_SIGNATURE_AT: usize = KYBER_PREKEY_AT + KYBER_KEY_LEN;
const CREATED_AT_AT: usize = KYBER_SIGNATURE_AT + SIGNATURE_LEN;
const BUNDLE_SIGNATURE_AT: usize = CREATED_AT_AT + 8;

/// The bytes before the bundle signature: the part the signature covers
/// (ADR 0025 §2.3, `bundle[0 .. 1817]`).
pub(super) const SIGNED_PART_LEN: usize = BUNDLE_SIGNATURE_AT;

// The offsets of ADR 0025 §2.2, as the ADR states them, and the total that
// `pigeon-proto` caps the wire message with.
const _: () = assert!(DEVICE_AT == 34);
const _: () = assert!(REGISTRATION_ID_AT == 67);
const _: () = assert!(SIGNED_PREKEY_AT == 75);
const _: () = assert!(KYBER_PREKEY_ID_AT == 172);
const _: () = assert!(KYBER_PREKEY_AT == 176);
const _: () = assert!(KYBER_SIGNATURE_AT == 1745);
const _: () = assert!(CREATED_AT_AT == 1809);
const _: () = assert!(SIGNED_PART_LEN == 1817);
const _: () = assert!(BUNDLE_SIGNATURE_AT + SIGNATURE_LEN == LINKING_BUNDLE_BYTES);

/// The fields of a bundle, copied out of (or into) the fixed layout. Public
/// data; nothing here is authenticated until the signatures verify.
#[derive(Clone)]
pub(super) struct Fields {
    pub(super) identity_public_key: [u8; CURVE_KEY_LEN],
    pub(super) device_auth_public_key: [u8; CURVE_KEY_LEN],
    pub(super) registration_id: RegistrationId,
    pub(super) signed_prekey_id: u32,
    pub(super) signed_prekey: [u8; CURVE_KEY_LEN],
    pub(super) signed_prekey_signature: [u8; SIGNATURE_LEN],
    pub(super) kyber_prekey_id: u32,
    pub(super) kyber_prekey: Box<[u8; KYBER_KEY_LEN]>,
    pub(super) kyber_prekey_signature: [u8; SIGNATURE_LEN],
    pub(super) created_at_ms: u64,
    pub(super) bundle_signature: [u8; SIGNATURE_LEN],
}

/// A linking bundle that is exactly 1 881 bytes with a known version, the
/// right key type bytes and an in-range registration id. **Nothing is
/// authenticated yet**: no key is checked for canonical form and no signature
/// is read. [`LinkingBundle::check_keys`] and then
/// [`CanonicalLinkingBundle::verify`](super::verified::CanonicalLinkingBundle::verify)
/// do that, or [`VerifiedLinkingBundle::verify`](super::verified::VerifiedLinkingBundle::verify)
/// in one call.
///
/// Public data. The only way to make one is [`LinkingBundle::parse`] (and the
/// signer, which parses what it just wrote), so every value has a valid
/// layout.
#[derive(Clone)]
pub struct LinkingBundle {
    bytes: Box<[u8; LINKING_BUNDLE_BYTES]>,
    fields: Fields,
}

impl LinkingBundle {
    /// Reads a bundle received from outside: the size first, before any field,
    /// then the structure of ADR 0025 §2.6.1 steps 2 and 3.
    ///
    /// # Errors
    ///
    /// [`LinkingBundleError::Length`] unless the input is exactly 1 881 bytes;
    /// [`LinkingBundleError::Version`] unless the version is `0x01`;
    /// [`LinkingBundleError::KeyType`] unless the three curve keys start with
    /// `0x05` and the Kyber key with `0x0A` (ML-KEM-1024);
    /// [`LinkingBundleError::RegistrationId`] outside `1..=0x3FFC`.
    pub fn parse(bytes: &[u8]) -> Result<Self, LinkingBundleError> {
        let exact = <&[u8; LINKING_BUNDLE_BYTES]>::try_from(bytes)
            .map_err(|_| LinkingBundleError::Length)?;
        let fields = Fields::read(exact)?;
        Ok(Self {
            bytes: Box::new(*exact),
            fields,
        })
    }

    /// The 1 881 bytes, as published.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; LINKING_BUNDLE_BYTES] {
        &self.bytes
    }

    /// The creation time the signer put in the bundle, milliseconds since the
    /// Unix epoch on the new device's clock. Unauthenticated until the
    /// signatures verify; the node's window check (ADR 0025 §2.6.1 step 4)
    /// uses it before any key work, as the ADR orders it.
    #[must_use]
    pub const fn created_at_ms(&self) -> u64 {
        self.fields.created_at_ms
    }

    /// The fingerprint of these exact bytes (ADR 0025 §2.4). A hash over the
    /// fixed-length input, so it identifies one byte string; the existing
    /// device compares it with the code's before it verifies anything, and
    /// also compares the `AccountId` it derives from the checked key.
    #[must_use]
    pub fn fingerprint(&self) -> LinkingFingerprint {
        LinkingFingerprint::of(&self.bytes)
    }

    /// Checks the three curve keys for canonical form (ADR 0001 section 2.9),
    /// then derives the account id from the checked identity key (ADR 0025
    /// §2.6.1 steps 7 and 8). The canonical check comes first and nothing is
    /// hashed before it, so one identity has one `AccountId`. The result
    /// authenticates nothing yet; see
    /// [`CanonicalLinkingBundle`].
    ///
    /// # Errors
    ///
    /// [`LinkingBundleError::InvalidKey`] for a key that is not canonical.
    pub fn check_keys(self) -> Result<CanonicalLinkingBundle, LinkingBundleError> {
        CanonicalLinkingBundle::from_bundle(self)
    }

    pub(super) const fn fields(&self) -> &Fields {
        &self.fields
    }

    /// Parses the bundle the signer just encoded from `fields`: the signer's
    /// output goes through the same reader as a bundle from outside.
    pub(super) fn from_fields(fields: &Fields) -> Result<Self, LinkingBundleError> {
        let bytes = fields.encode()?;
        Self::parse(&*bytes)
    }
}

impl Fields {
    /// Copies the fields out of a bundle of the right length and checks the
    /// structure.
    fn read(bytes: &[u8; LINKING_BUNDLE_BYTES]) -> Result<Self, LinkingBundleError> {
        if take::<1>(bytes, VERSION_AT)?[0] != BUNDLE_VERSION {
            return Err(LinkingBundleError::Version);
        }
        let identity_public_key = take(bytes, IDENTITY_AT)?;
        let device_auth_public_key = take(bytes, DEVICE_AT)?;
        let signed_prekey = take(bytes, SIGNED_PREKEY_AT)?;
        let kyber_prekey = Box::new(take(bytes, KYBER_PREKEY_AT)?);
        check_type_bytes(
            [
                &identity_public_key,
                &device_auth_public_key,
                &signed_prekey,
            ],
            &kyber_prekey,
        )?;
        // Last of step 3, after the type bytes: the order of ADR 0025 §2.6.1.
        let registration_id =
            RegistrationId::new(u32::from_be_bytes(take(bytes, REGISTRATION_ID_AT)?))
                .map_err(|_| LinkingBundleError::RegistrationId)?;
        Ok(Self {
            identity_public_key,
            device_auth_public_key,
            registration_id,
            signed_prekey_id: u32::from_be_bytes(take(bytes, SIGNED_PREKEY_ID_AT)?),
            signed_prekey,
            signed_prekey_signature: take(bytes, SIGNED_PREKEY_SIGNATURE_AT)?,
            kyber_prekey_id: u32::from_be_bytes(take(bytes, KYBER_PREKEY_ID_AT)?),
            kyber_prekey,
            kyber_prekey_signature: take(bytes, KYBER_SIGNATURE_AT)?,
            created_at_ms: u64::from_be_bytes(take(bytes, CREATED_AT_AT)?),
            bundle_signature: take(bytes, BUNDLE_SIGNATURE_AT)?,
        })
    }

    /// The bytes before the bundle signature, written from the fields.
    pub(super) fn signed_part(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGNED_PART_LEN);
        out.push(BUNDLE_VERSION);
        out.extend_from_slice(&self.identity_public_key);
        out.extend_from_slice(&self.device_auth_public_key);
        out.extend_from_slice(&self.registration_id.get().to_be_bytes());
        out.extend_from_slice(&self.signed_prekey_id.to_be_bytes());
        out.extend_from_slice(&self.signed_prekey);
        out.extend_from_slice(&self.signed_prekey_signature);
        out.extend_from_slice(&self.kyber_prekey_id.to_be_bytes());
        out.extend_from_slice(&*self.kyber_prekey);
        out.extend_from_slice(&self.kyber_prekey_signature);
        out.extend_from_slice(&self.created_at_ms.to_be_bytes());
        out
    }

    /// The whole bundle: the signed part and the bundle signature.
    pub(super) fn encode(&self) -> Result<Box<[u8; LINKING_BUNDLE_BYTES]>, LinkingBundleError> {
        let mut out = self.signed_part();
        out.extend_from_slice(&self.bundle_signature);
        <[u8; LINKING_BUNDLE_BYTES]>::try_from(out)
            .map(Box::new)
            .map_err(|_| LinkingBundleError::Internal)
    }
}

/// The type bytes of step 3: `0x05` on the three curve keys, `0x0A`
/// (ML-KEM-1024) on the Kyber key.
fn check_type_bytes(
    curve_keys: [&[u8; CURVE_KEY_LEN]; 3],
    kyber_prekey: &[u8; KYBER_KEY_LEN],
) -> Result<(), LinkingBundleError> {
    let curve_ok = curve_keys.iter().all(|key| key[0] == CURVE_KEY_TYPE);
    if curve_ok && kyber_prekey[0] == KYBER_KEY_TYPE {
        Ok(())
    } else {
        Err(LinkingBundleError::KeyType)
    }
}

/// `N` bytes of `bytes` from `at`. The offsets are compile-time constants of a
/// bundle of the right length, so the error is unreachable.
fn take<const N: usize>(
    bytes: &[u8; LINKING_BUNDLE_BYTES],
    at: usize,
) -> Result<[u8; N], LinkingBundleError> {
    bytes
        .get(at..at + N)
        .and_then(|part| <[u8; N]>::try_from(part).ok())
        .ok_or(LinkingBundleError::Internal)
}

impl fmt::Debug for LinkingBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkingBundle").finish_non_exhaustive()
    }
}

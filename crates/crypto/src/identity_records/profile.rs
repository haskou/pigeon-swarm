// SPDX-License-Identifier: AGPL-3.0-only
//! `Profile`: display name, bio, the inline thumbnails of the avatar and the banner, and references
//! to their originals (spec §3.1), dual-signed like the other identity records (ADR 0012 section 2.8).
//!
//! An original is stored outside the record and named by
//! [`ImageReference`]: SHA-256 over the stored bytes, their length and their
//! format, which is WebP only. The signature covers the reference, so
//! [`image_reference`] (for the publisher) and [`original_matches`] (for a
//! reader that fetched the bytes) are the two ends of that binding.

use std::fmt;

use pigeon_proto::identity_records::{
    ImageFormat, ImageReference, Profile, RecordExtras, Signed, Thumbnail,
};
use sha2::{Digest, Sha256};

use super::{AccountKeys, RecordCodec, RecordSigner, verify_decoded_with};
use crate::account::AccountId;
use crate::error::RecordError;
use crate::signature_gate::{Gated, Slot};

/// What a `Profile` says, without its account and version.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ProfileContent {
    /// Free-form, untrusted UTF-8 (ADR 0011 section 2.6.4).
    pub display_name: String,
    /// Free-form, untrusted UTF-8; empty means absent (ADR 0011 section 2.6.4).
    pub bio: String,
    /// The avatar, inline.
    pub avatar_thumbnail: Option<Thumbnail>,
    /// The banner, inline.
    pub banner_thumbnail: Option<Thumbnail>,
    /// The avatar original, stored elsewhere.
    pub avatar_original: Option<ImageReference>,
    /// The banner original, stored elsewhere.
    pub banner_original: Option<ImageReference>,
}

/// The lengths and flags only: the display name and the bio are untrusted
/// personal text, and a log line must never carry them.
impl fmt::Debug for ProfileContent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileContent")
            .field("display_name_len", &self.display_name.len())
            .field("bio_len", &self.bio.len())
            .field("avatar_thumbnail", &self.avatar_thumbnail)
            .field("banner_thumbnail", &self.banner_thumbnail)
            .field("avatar_original", &self.avatar_original.is_some())
            .field("banner_original", &self.banner_original.is_some())
            .finish()
    }
}

/// A `Profile` whose canonical form, account, version and both signatures
/// were checked. The content is still untrusted (ADR 0011 section 2.6.4): the
/// signature says the account chose it, not that it is true.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedProfile {
    account_id: AccountId,
    version: u64,
    content: ProfileContent,
    extras: RecordExtras,
}

/// The version, the extras and the content's own length-only form.
impl fmt::Debug for VerifiedProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedProfile")
            .field("version", &self.version)
            .field("content", &self.content)
            .field("extras", &self.extras)
            .finish_non_exhaustive()
    }
}

impl VerifiedProfile {
    /// Verifies a received `Profile` against the account's keys (from a
    /// verified `IdentityDoc` or the account's own signer); the version must
    /// be newer than `known_version` (spec §3.1).
    ///
    /// # Errors
    ///
    /// The first check that fails, as a [`RecordError`].
    pub fn verify(
        bytes: &[u8],
        keys: &AccountKeys,
        known_version: Option<u64>,
    ) -> Result<Self, RecordError> {
        Self::verify_with(bytes, keys, known_version, || Ok(()))
    }

    /// [`Self::verify`] for a node: `slot` is asked after every check that needs
    /// no signature and right before the first signature.
    ///
    /// # Errors
    ///
    /// [`Gated::Busy`] when the gate is full, with no signature run; otherwise
    /// [`Gated::Refused`] with the error of [`Self::verify`].
    pub fn verify_gated(
        bytes: &[u8],
        keys: &AccountKeys,
        known_version: Option<u64>,
        slot: &mut Slot<'_>,
    ) -> Result<Self, Gated<RecordError>> {
        Self::verify_with(bytes, keys, known_version, || slot.before_signature())
    }

    /// The one body of [`Self::verify`] and [`Self::verify_gated`].
    fn verify_with<R: From<RecordError>>(
        bytes: &[u8],
        keys: &AccountKeys,
        known_version: Option<u64>,
        before_signature: impl FnOnce() -> Result<(), R>,
    ) -> Result<Self, R> {
        let signed: Signed<Profile> =
            <Profile as RecordCodec>::decode(bytes).map_err(RecordError::from)?;
        verify_decoded_with(&signed, keys, None, known_version, before_signature)?;
        let Signed { fields, .. } = signed;
        Ok(Self {
            account_id: keys.account_id,
            version: fields.version,
            content: ProfileContent {
                display_name: fields.display_name,
                bio: fields.bio,
                avatar_thumbnail: fields.avatar_thumbnail,
                banner_thumbnail: fields.banner_thumbnail,
                avatar_original: fields.avatar_original,
                banner_original: fields.banner_original,
            },
            extras: fields.extras,
        })
    }

    /// The account.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The record version.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// The display name, the bio and the images.
    #[must_use]
    pub const fn content(&self) -> &ProfileContent {
        &self.content
    }

    /// The capabilities and extensions, as signed (spec §3.10.3).
    #[must_use]
    pub const fn extras(&self) -> &RecordExtras {
        &self.extras
    }
}

/// The descriptor of `original`: its SHA-256 and exact length, with the
/// `format` and the size the publisher declares (decoding the image to check
/// them is the client's). [`ImageFormat`] holds only WebP, so no PNG or JPEG
/// reference can be built (ADR 0017 IC1). The slot's caps are checked when
/// the `Profile` is signed.
///
/// # Errors
///
/// [`RecordError::InvalidImage`] for an empty original or one whose length
/// does not fit the 32-bit length field.
pub fn image_reference(
    format: ImageFormat,
    width: u16,
    height: u16,
    original: &[u8],
) -> Result<ImageReference, RecordError> {
    let byte_length = u32::try_from(original.len())
        .ok()
        .filter(|length| *length > 0)
        .ok_or(RecordError::InvalidImage)?;
    #[cfg(feature = "test-support")]
    crate::work_count::record_hashed_bytes(original.len());
    Ok(ImageReference {
        format,
        sha256: Sha256::digest(original).into(),
        byte_length,
        width,
        height,
    })
}

/// Whether `original`, fetched from storage, is the image `reference` names:
/// same length and same SHA-256. A reader shows an original only when this
/// holds.
#[must_use]
pub fn original_matches(reference: &ImageReference, original: &[u8]) -> bool {
    u32::try_from(original.len()).is_ok_and(|length| length == reference.byte_length) && {
        #[cfg(feature = "test-support")]
        crate::work_count::record_hashed_bytes(original.len());
        <[u8; 32]>::from(Sha256::digest(original)) == reference.sha256
    }
}

impl RecordSigner<'_> {
    /// Signs a `Profile` of `version` with `content`. `replaces` is the
    /// account's own profile this one replaces, `None` for the first: its
    /// unknown capabilities and unknown non-critical extensions are carried
    /// into the new profile byte-exact (spec §3.10.3, writer carry-forward).
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] when `replaces` is another account's
    /// profile; [`RecordError::Encoding`] for a display name, bio or thumbnail over its cap, text
    /// with a control character the rule refuses, a
    /// thumbnail that is not its slot's exact size, or an original
    /// descriptor outside its slot's caps;
    /// [`RecordError::Internal`] if a library refuses to sign.
    pub fn profile(
        &self,
        version: u64,
        content: ProfileContent,
        replaces: Option<&VerifiedProfile>,
    ) -> Result<Vec<u8>, RecordError> {
        let extras = self
            .carried_extras::<Profile>(replaces.map(|previous| &previous.account_id), || {
                Ok(replaces.map(|previous| &previous.extras))
            })?;
        self.sign(Profile {
            account_id: *self.keys().account_id().as_bytes(),
            version,
            display_name: content.display_name,
            bio: content.bio,
            avatar_thumbnail: content.avatar_thumbnail,
            banner_thumbnail: content.banner_thumbnail,
            avatar_original: content.avatar_original,
            banner_original: content.banner_original,
            extras,
        })
    }
}

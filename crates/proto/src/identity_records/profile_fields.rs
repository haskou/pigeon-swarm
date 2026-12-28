// SPDX-License-Identifier: AGPL-3.0-only
//! The values of a `Profile` and their structural rules: display name, the
//! two inline thumbnails and the two original descriptors, each image slot
//! with its own caps (spec §3.10.3 and §3.1).

use std::fmt;

use super::PROFILE_DOMAIN;
use super::error::{RecordEncodingError, RecordField};
use super::extensions::{KNOWN_PROFILE_EXTENSIONS, RecordExtras};
use super::fields::{AccountPrefix, IdentityRecordFields};
use super::layout;
use super::limits::{
    ACCOUNT_ID_BYTES, AVATAR_THUMBNAIL_HEIGHT, AVATAR_THUMBNAIL_WIDTH, BANNER_THUMBNAIL_HEIGHT,
    BANNER_THUMBNAIL_WIDTH, IMAGE_SHA256_BYTES, MAX_AVATAR_ORIGINAL_BYTES,
    MAX_AVATAR_ORIGINAL_HEIGHT, MAX_AVATAR_ORIGINAL_WIDTH, MAX_AVATAR_THUMBNAIL_BYTES,
    MAX_BANNER_ORIGINAL_BYTES, MAX_BANNER_ORIGINAL_HEIGHT, MAX_BANNER_ORIGINAL_WIDTH,
    MAX_BANNER_THUMBNAIL_BYTES,
};
use super::text_rules::{check_bio, check_display_name};
use crate::signing_domain::{Identity, SigningDomain};

/// Image format of a thumbnail or an original: a closed list that holds only
/// simple lossy WebP, the one form a reader decodes (ADR 0017 section 2.4).
/// The wire values 1 and 2 are reserved and a reader refuses them like any
/// value outside the list, so a received `Profile` never names a PNG or JPEG
/// decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    /// WebP, lossy VP8 only, in the simple form.
    Webp,
}

/// An image carried inline in the [`Profile`]: WebP, with its declared
/// dimensions, which must be its slot's exact size. The declared fields
/// are checked here; decoding the image is the client's.
#[derive(Clone, PartialEq, Eq)]
pub struct Thumbnail {
    /// Its format, [`ImageFormat::Webp`].
    pub format: ImageFormat,
    /// Declared width in pixels.
    pub width: u16,
    /// Declared height in pixels.
    pub height: u16,
    /// Its bytes, 1 up to the slot's cap.
    pub image: Vec<u8>,
}

/// The format, size and length, never the image bytes.
impl fmt::Debug for Thumbnail {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Thumbnail")
            .field("format", &self.format)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("len", &self.image.len())
            .finish()
    }
}

/// An original image stored elsewhere, described by its content: SHA-256 over
/// the stored bytes, their exact length, their format (WebP only, like a
/// thumbnail) and their dimensions (spec §3.1). A reader fetches the bytes
/// and accepts them only if the hash and the length match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageReference {
    /// Format of the stored image.
    pub format: ImageFormat,
    /// SHA-256 of the stored bytes.
    pub sha256: [u8; IMAGE_SHA256_BYTES],
    /// Number of stored bytes, 1 up to the slot's cap.
    pub byte_length: u32,
    /// Declared width in pixels, 1 up to the slot's cap.
    pub width: u16,
    /// Declared height in pixels, 1 up to the slot's cap.
    pub height: u16,
}

/// `Profile` (spec §3.1): display name, bio, the inline thumbnails of the avatar
/// and the banner, and references to their originals. Not the username
/// (ADR 0011 section 2.6.4). Every image is optional and independent of the
/// others.
#[derive(Clone, PartialEq, Eq)]
pub struct Profile {
    /// The account.
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    /// Monotonic version.
    pub version: u64,
    /// Free-form, untrusted UTF-8, at most `MAX_DISPLAY_NAME_BYTES` bytes, no
    /// control character.
    pub display_name: String,
    /// Free-form, untrusted UTF-8, at most `MAX_BIO_CHARS` scalar values and
    /// `MAX_BIO_BYTES` bytes, no control character but the line feed; empty
    /// means absent.
    pub bio: String,
    /// WebP, exactly 192x192, at most [`MAX_AVATAR_THUMBNAIL_BYTES`].
    pub avatar_thumbnail: Option<Thumbnail>,
    /// WebP, exactly 768x256, at most [`MAX_BANNER_THUMBNAIL_BYTES`].
    pub banner_thumbnail: Option<Thumbnail>,
    /// The avatar original.
    pub avatar_original: Option<ImageReference>,
    /// The banner original.
    pub banner_original: Option<ImageReference>,
    /// Capabilities and extensions (spec §3.10.3).
    pub extras: RecordExtras,
}

/// No display name and no bio (untrusted text in a log line) and no image bytes.
impl fmt::Debug for Profile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Profile")
            .field("account_id", &AccountPrefix(&self.account_id))
            .field("version", &self.version)
            .field("display_name_len", &self.display_name.len())
            .field("bio_len", &self.bio.len())
            .field("avatar_thumbnail", &self.avatar_thumbnail)
            .field("banner_thumbnail", &self.banner_thumbnail)
            .field("avatar_original", &self.avatar_original.is_some())
            .field("banner_original", &self.banner_original.is_some())
            .field("extras", &self.extras)
            .finish()
    }
}

impl IdentityRecordFields for Profile {
    const DOMAIN: SigningDomain<Identity> = PROFILE_DOMAIN;
    const KNOWN_EXTENSION_TYPES: &'static [u32] = KNOWN_PROFILE_EXTENSIONS;

    fn account_id(&self) -> &[u8; ACCOUNT_ID_BYTES] {
        &self.account_id
    }

    fn version(&self) -> u64 {
        self.version
    }

    fn extras(&self) -> &RecordExtras {
        &self.extras
    }

    fn validate(&self) -> Result<(), RecordEncodingError> {
        check_display_name(&self.display_name)?;
        check_bio(&self.bio)?;
        check_thumbnail(self.avatar_thumbnail.as_ref(), &AVATAR_THUMBNAIL)?;
        check_thumbnail(self.banner_thumbnail.as_ref(), &BANNER_THUMBNAIL)?;
        check_reference(self.avatar_original.as_ref(), &AVATAR_ORIGINAL)?;
        check_reference(self.banner_original.as_ref(), &BANNER_ORIGINAL)?;
        self.extras
            .check_critical_known(Self::KNOWN_EXTENSION_TYPES)
    }

    fn signed_message(&self) -> Result<Vec<u8>, RecordEncodingError> {
        self.validate()?;
        Ok(layout::profile(self))
    }
}

/// The rules of one thumbnail slot (provisional values in `limits`).
struct ThumbnailSlot {
    field: RecordField,
    width: u16,
    height: u16,
    max_bytes: usize,
}

const AVATAR_THUMBNAIL: ThumbnailSlot = ThumbnailSlot {
    field: RecordField::AvatarThumbnail,
    width: AVATAR_THUMBNAIL_WIDTH,
    height: AVATAR_THUMBNAIL_HEIGHT,
    max_bytes: MAX_AVATAR_THUMBNAIL_BYTES,
};

const BANNER_THUMBNAIL: ThumbnailSlot = ThumbnailSlot {
    field: RecordField::BannerThumbnail,
    width: BANNER_THUMBNAIL_WIDTH,
    height: BANNER_THUMBNAIL_HEIGHT,
    max_bytes: MAX_BANNER_THUMBNAIL_BYTES,
};

/// The rules of one original slot (provisional values in `limits`).
struct OriginalSlot {
    field: RecordField,
    max_bytes: u32,
    max_width: u16,
    max_height: u16,
}

const AVATAR_ORIGINAL: OriginalSlot = OriginalSlot {
    field: RecordField::AvatarOriginal,
    max_bytes: MAX_AVATAR_ORIGINAL_BYTES,
    max_width: MAX_AVATAR_ORIGINAL_WIDTH,
    max_height: MAX_AVATAR_ORIGINAL_HEIGHT,
};

const BANNER_ORIGINAL: OriginalSlot = OriginalSlot {
    field: RecordField::BannerOriginal,
    max_bytes: MAX_BANNER_ORIGINAL_BYTES,
    max_width: MAX_BANNER_ORIGINAL_WIDTH,
    max_height: MAX_BANNER_ORIGINAL_HEIGHT,
};

/// A present thumbnail has its slot's exact declared size and 1 to the slot's
/// cap of bytes. Its format is WebP by type: the one format rule of every
/// image slot is the decoder's (`codec::image_format_from_wire`).
fn check_thumbnail(
    thumbnail: Option<&Thumbnail>,
    slot: &ThumbnailSlot,
) -> Result<(), RecordEncodingError> {
    let Some(thumbnail) = thumbnail else {
        return Ok(());
    };
    if (thumbnail.width, thumbnail.height) != (slot.width, slot.height) {
        return Err(RecordEncodingError::InvalidDimensions {
            field: slot.field,
            width: u32::from(thumbnail.width),
            height: u32::from(thumbnail.height),
        });
    }
    if thumbnail.image.is_empty() || thumbnail.image.len() > slot.max_bytes {
        return Err(RecordEncodingError::FieldLength {
            field: slot.field,
            len: thumbnail.image.len(),
        });
    }
    Ok(())
}

/// A present reference describes 1 to the slot's cap of bytes and a size of
/// at least 1x1 and at most the slot's maximum. Its format is WebP by type,
/// under the same rule as a thumbnail's.
fn check_reference(
    reference: Option<&ImageReference>,
    slot: &OriginalSlot,
) -> Result<(), RecordEncodingError> {
    let Some(reference) = reference else {
        return Ok(());
    };
    if reference.byte_length == 0 || reference.byte_length > slot.max_bytes {
        return Err(RecordEncodingError::FieldLength {
            field: slot.field,
            len: usize::try_from(reference.byte_length).unwrap_or(usize::MAX),
        });
    }
    let width_ok = (1..=slot.max_width).contains(&reference.width);
    let height_ok = (1..=slot.max_height).contains(&reference.height);
    if !(width_ok && height_ok) {
        return Err(RecordEncodingError::InvalidDimensions {
            field: slot.field,
            width: u32::from(reference.width),
            height: u32::from(reference.height),
        });
    }
    Ok(())
}

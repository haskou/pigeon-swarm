// SPDX-License-Identifier: AGPL-3.0-only
//! The thumbnails of a profile against the received-picture check (ADR 0017 section 2.4): the
//! writer's self-check before it signs and the reader's check after the signatures.
//!
//! Nothing here decodes a picture; the check reads the container and the key frame header only.
//! A reader keeps a record whose picture fails and drops the picture.

use std::fmt;

use pigeon_crypto::identity_records::profile::ProfileContent;
use pigeon_image::webp::{ReceivedRole, ReceivedWebpError, validate_received};
use pigeon_proto::identity_records::{
    AVATAR_THUMBNAIL_HEIGHT, AVATAR_THUMBNAIL_WIDTH, BANNER_THUMBNAIL_HEIGHT,
    BANNER_THUMBNAIL_WIDTH, ImageFormat, Thumbnail,
};

use super::ProfileRecordError;

/// The two inline pictures of a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PictureSlot {
    /// The avatar thumbnail, 192 x 192.
    Avatar,
    /// The banner thumbnail, 768 x 256.
    Banner,
}

impl PictureSlot {
    /// The limits the received-picture check applies to this slot.
    const fn role(self) -> ReceivedRole {
        match self {
            Self::Avatar => ReceivedRole::AvatarThumbnail,
            Self::Banner => ReceivedRole::BannerThumbnail,
        }
    }

    /// The thumbnail record of `webp` for this slot, declared at the slot's exact size. The
    /// declared size is the slot's, never the file's: the picture check compares the two.
    #[must_use]
    pub const fn thumbnail(self, webp: Vec<u8>) -> Thumbnail {
        let (width, height) = match self {
            Self::Avatar => (AVATAR_THUMBNAIL_WIDTH, AVATAR_THUMBNAIL_HEIGHT),
            Self::Banner => (BANNER_THUMBNAIL_WIDTH, BANNER_THUMBNAIL_HEIGHT),
        };
        Thumbnail {
            format: ImageFormat::Webp,
            width,
            height,
            image: webp,
        }
    }
}

impl fmt::Display for PictureSlot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Avatar => "avatar",
            Self::Banner => "banner",
        })
    }
}

/// A thumbnail that passed the received-picture check for its slot: a simple lossy WebP of the
/// slot's exact size, byte for byte as it was received.
#[derive(Clone, PartialEq, Eq)]
pub struct CheckedPicture {
    webp: Vec<u8>,
}

impl CheckedPicture {
    /// The WebP file.
    #[must_use]
    pub fn webp(&self) -> &[u8] {
        &self.webp
    }
}

/// The length only: a picture is content and stays out of logs.
impl fmt::Debug for CheckedPicture {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CheckedPicture")
            .field("len", &self.webp.len())
            .finish()
    }
}

/// What a reader makes of one thumbnail of a verified profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceivedPicture {
    /// The profile has no such picture.
    Absent,
    /// The picture passed the check.
    Shown(CheckedPicture),
    /// The picture failed the check and is dropped; the record is kept (ADR 0017 section 2.4).
    Dropped(ReceivedWebpError),
}

/// The two thumbnails of a verified profile, each checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilePictures {
    /// The avatar.
    pub avatar: ReceivedPicture,
    /// The banner.
    pub banner: ReceivedPicture,
}

/// The check of one thumbnail for `slot`.
fn check_thumbnail(
    slot: PictureSlot,
    thumbnail: &Thumbnail,
) -> Result<CheckedPicture, ReceivedWebpError> {
    let limits = slot.role().limits();
    let checked = validate_received(&thumbnail.image, &limits)?;
    Ok(CheckedPicture {
        webp: checked.bytes().to_vec(),
    })
}

/// Checks each thumbnail of `content` for the reader. Call it only on the content of a profile
/// whose signatures verified: the record is trusted by then, the picture is not yet.
#[must_use]
pub fn check_received_pictures(content: &ProfileContent) -> ProfilePictures {
    let picture = |slot, thumbnail: Option<&Thumbnail>| {
        thumbnail.map_or(ReceivedPicture::Absent, |thumbnail| {
            match check_thumbnail(slot, thumbnail) {
                Ok(checked) => ReceivedPicture::Shown(checked),
                Err(refusal) => ReceivedPicture::Dropped(refusal),
            }
        })
    };
    ProfilePictures {
        avatar: picture(PictureSlot::Avatar, content.avatar_thumbnail.as_ref()),
        banner: picture(PictureSlot::Banner, content.banner_thumbnail.as_ref()),
    }
}

/// The writer's self-check: every present thumbnail of `content` passes the same check a reader
/// runs, or nothing is signed (ADR 0017 IC9). It refuses a container with an `EXIF`, `ICCP` or
/// `XMP` chunk, so no camera metadata is signed.
///
/// # Errors
/// [`ProfileRecordError::Picture`] for the first thumbnail that fails, avatar first.
pub(super) fn check_own_pictures(content: &ProfileContent) -> Result<(), ProfileRecordError> {
    for (slot, thumbnail) in [
        (PictureSlot::Avatar, content.avatar_thumbnail.as_ref()),
        (PictureSlot::Banner, content.banner_thumbnail.as_ref()),
    ] {
        if let Some(thumbnail) = thumbnail {
            check_thumbnail(slot, thumbnail)
                .map_err(|source| ProfileRecordError::Picture { slot, source })?;
        }
    }
    Ok(())
}

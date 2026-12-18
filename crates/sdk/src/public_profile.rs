// SPDX-License-Identifier: AGPL-3.0-only
//! The public profile of an account: the display name, the bio and the two small pictures that the
//! account signs and publishes, and that a contact shows only after its signature verified (ADR
//! 0011 section 2.6.4, ADR 0014 section 2.9). The own profile is edited and published by
//! [`Messenger::publish_own_profile`](crate::Messenger::publish_own_profile); a contact's is
//! fetched by [`Messenger::fetch_contact_profile`](crate::Messenger::fetch_contact_profile) and
//! read by [`Messenger::contact_profile`](crate::Messenger::contact_profile).
//!
//! The name, the bio and the pictures are personal text the account chose and any reader of the
//! record can read; they are untrusted content (the signature says the account chose it, not that
//! it is true). The types here hold them, so none has a `Display` or a `Serialize`, and each
//! `Debug` prints lengths and states only. The picture check of `pigeon-core` decides what is
//! shown: a picture that fails it is [`PictureView::Dropped`] and the rest of the profile is kept
//! (ADR 0017 section 2.4). Nothing here decodes a picture.
//!
//! The name is `PublicProfile` because [`Profile`](crate::Profile) is the local profile file.

use std::fmt;

use pigeon_core::profile_record::{ProfilePictures, ReceivedPicture};
use pigeon_crypto::identity_records::profile::VerifiedProfile;

/// A picture as a simple lossy `WebP` file. The file is checked when the profile is signed or
/// shown, not when this is made. It holds image bytes, so its `Debug` prints the length only.
#[derive(Clone, PartialEq, Eq)]
pub struct ProfilePicture(Vec<u8>);

impl ProfilePicture {
    /// A picture from the bytes of a `WebP` file.
    #[must_use]
    pub const fn from_webp(webp: Vec<u8>) -> Self {
        Self(webp)
    }

    /// The `WebP` file.
    #[must_use]
    pub fn webp(&self) -> &[u8] {
        &self.0
    }

    /// The `WebP` file, moved out.
    pub(crate) fn into_webp(self) -> Vec<u8> {
        self.0
    }
}

impl fmt::Debug for ProfilePicture {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfilePicture")
            .field("len", &self.0.len())
            .finish()
    }
}

/// What the user types into the own profile: the whole content of the next version. A field left
/// empty or `None` is absent from the profile, so an edit that changes one field repeats the
/// others.
///
/// The avatar must be 192 x 192 and the banner 768 x 256, a simple lossy `WebP` without `EXIF`,
/// `ICCP` or `XMP` chunks; the name is at most `MAX_DISPLAY_NAME_BYTES` bytes with no control
/// character; the bio is at most 190 characters and 760 bytes with no control character
/// but the line feed. A refusal is
/// [`SdkError::ProfileRefused`](crate::error::SdkError::ProfileRefused) and nothing is signed.
#[derive(Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct ProfileEdit {
    /// The display name.
    pub display_name: String,
    /// The bio.
    pub bio: String,
    /// The avatar.
    pub avatar: Option<ProfilePicture>,
    /// The banner.
    pub banner: Option<ProfilePicture>,
}

impl ProfileEdit {
    /// An edit with this name and bio and no picture.
    #[must_use]
    pub fn new(display_name: impl Into<String>, bio: impl Into<String>) -> Self {
        Self {
            display_name: display_name.into(),
            bio: bio.into(),
            avatar: None,
            banner: None,
        }
    }

    /// The same edit with `avatar` as the avatar.
    #[must_use]
    pub fn with_avatar(self, avatar: ProfilePicture) -> Self {
        Self {
            avatar: Some(avatar),
            ..self
        }
    }

    /// The same edit with `banner` as the banner.
    #[must_use]
    pub fn with_banner(self, banner: ProfilePicture) -> Self {
        Self {
            banner: Some(banner),
            ..self
        }
    }
}

/// The lengths only: the name and the bio are personal text.
impl fmt::Debug for ProfileEdit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileEdit")
            .field("display_name_len", &self.display_name.len())
            .field("bio_len", &self.bio.len())
            .field("avatar", &self.avatar)
            .field("banner", &self.banner)
            .finish()
    }
}

/// What a front end may show of one picture of a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PictureView {
    /// The profile has no such picture.
    Absent,
    /// The picture passed the check of its slot.
    Shown(ProfilePicture),
    /// The picture failed the check and is not shown; the rest of the profile is.
    Dropped,
}

impl PictureView {
    fn of(picture: ReceivedPicture) -> Self {
        match picture {
            ReceivedPicture::Absent => Self::Absent,
            ReceivedPicture::Shown(checked) => {
                Self::Shown(ProfilePicture::from_webp(checked.webp().to_vec()))
            }
            ReceivedPicture::Dropped(_refusal) => Self::Dropped,
        }
    }
}

/// A verified profile: the content of a record whose signatures held for the account it is shown
/// for, at the version it carries. The content is still untrusted text.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicProfile {
    version: u64,
    display_name: String,
    bio: String,
    avatar: PictureView,
    banner: PictureView,
}

impl PublicProfile {
    /// The profile of a verified record, its pictures as `pictures` checked them.
    pub(crate) fn of(verified: &VerifiedProfile, pictures: ProfilePictures) -> Self {
        let content = verified.content();
        Self {
            version: verified.version(),
            display_name: content.display_name.clone(),
            bio: content.bio.clone(),
            avatar: PictureView::of(pictures.avatar),
            banner: PictureView::of(pictures.banner),
        }
    }

    /// The version of the record.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// The display name; empty when the profile has none. Untrusted text.
    #[must_use]
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// The bio; empty when the profile has none. Untrusted text, which may hold line feeds.
    #[must_use]
    pub fn bio(&self) -> &str {
        &self.bio
    }

    /// The avatar.
    #[must_use]
    pub const fn avatar(&self) -> &PictureView {
        &self.avatar
    }

    /// The banner.
    #[must_use]
    pub const fn banner(&self) -> &PictureView {
        &self.banner
    }
}

/// The version, the lengths and the state of each picture: never the name or the bio.
impl fmt::Debug for PublicProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PublicProfile")
            .field("version", &self.version)
            .field("display_name_len", &self.display_name.len())
            .field("bio_len", &self.bio.len())
            .field("avatar", &self.avatar)
            .field("banner", &self.banner)
            .finish()
    }
}

/// The own profile as this device keeps it, and whether a node holds exactly these bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnProfile {
    profile: PublicProfile,
    published: bool,
}

impl OwnProfile {
    pub(crate) const fn new(profile: PublicProfile, published: bool) -> Self {
        Self { profile, published }
    }

    /// The profile that was signed last.
    #[must_use]
    pub const fn profile(&self) -> &PublicProfile {
        &self.profile
    }

    /// Whether a node accepted this version. `false` after a signature whose send did not finish:
    /// publishing the same edit again sends the very same bytes.
    #[must_use]
    pub const fn is_published(&self) -> bool {
        self.published
    }
}

/// What asking a node for the profile of a contact came to.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContactProfileFetch {
    /// The node holds no profile for the account.
    NotPublished,
    /// The node served the very record this device holds: nothing changed, no signature was
    /// checked.
    Unchanged,
    /// The node served a newer record that verified; it is held now.
    Updated(PublicProfile),
}

#[cfg(test)]
mod tests;

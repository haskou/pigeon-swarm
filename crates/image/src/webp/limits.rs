// SPDX-License-Identifier: AGPL-3.0-only
//! The limits of each role of a received picture (ADR 0017 section 2.4).
//!
//! The numbers of the avatar and banner rows are the user's decision recorded
//! in spec section 3.1 (2026-10-23); the link-preview row repeats what ADR 0016
//! section 2.5 proposes. The decoded-byte cap is derived: `width x height x 3`,
//! because a lossy WebP decodes to RGB8 (ADR 0017 section 7, probe 3).

/// Bytes per pixel of the RGB8 buffer a lossy WebP decodes to (IC8).
pub(super) const RGB_BYTES_PER_PIXEL: usize = 3;

/// What the width and height of the key frame must satisfy for a role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DimensionRule {
    /// Both sides are exactly these values (the thumbnails).
    Exactly {
        /// Required width in pixels.
        width: u32,
        /// Required height in pixels.
        height: u32,
    },
    /// Both sides are non-zero and at most these values (the originals and the
    /// link-preview picture).
    AtMost {
        /// Largest width in pixels.
        width: u32,
        /// Largest height in pixels.
        height: u32,
    },
}

impl DimensionRule {
    /// Whether a picture of `width` x `height` satisfies the rule.
    pub(super) const fn allows(self, width: u32, height: u32) -> bool {
        match self {
            Self::Exactly {
                width: required_width,
                height: required_height,
            } => width == required_width && height == required_height,
            Self::AtMost {
                width: largest_width,
                height: largest_height,
            } => width <= largest_width && height <= largest_height,
        }
    }
}

/// The three limits a received picture is checked against, before any decoder
/// is built (IC2). Obtained from a [`ReceivedRole`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceivedLimits {
    maximum_file_bytes: usize,
    dimensions: DimensionRule,
    maximum_decoded_bytes: usize,
}

impl ReceivedLimits {
    /// The cap on the length of the received bytes.
    #[must_use]
    pub const fn maximum_file_bytes(&self) -> usize {
        self.maximum_file_bytes
    }

    /// The rule for the width and the height of the key frame.
    #[must_use]
    pub const fn dimensions(&self) -> DimensionRule {
        self.dimensions
    }

    /// The cap on `width x height x 3`, the size of the RGB8 buffer.
    #[must_use]
    pub const fn maximum_decoded_bytes(&self) -> usize {
        self.maximum_decoded_bytes
    }
}

/// The places where a received picture is used, each with its own limits.
///
/// A role is data: a new place (stickers, attachments) adds a role and a
/// decision of its own and never widens an existing row (ADR 0017 section
/// 2.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceivedRole {
    /// The inline avatar of a profile: at most 12 288 bytes, exactly 192 x 192.
    AvatarThumbnail,
    /// The inline banner of a profile: at most 24 576 bytes, exactly 768 x 256.
    BannerThumbnail,
    /// The avatar original: at most 1 MiB, at most 1024 x 1024.
    AvatarOriginal,
    /// The banner original: at most 2 MiB, at most 1800 x 600.
    BannerOriginal,
    /// The picture of a link preview: at most 12 KiB, at most 320 x 320
    /// (proposed by ADR 0016 section 2.5).
    LinkPreview,
}

impl ReceivedRole {
    /// The limits of this role (ADR 0017 section 2.4, "Roles and limits").
    #[must_use]
    pub const fn limits(self) -> ReceivedLimits {
        match self {
            Self::AvatarThumbnail => new_limits(12_288, exactly(192, 192), 110_592),
            Self::BannerThumbnail => new_limits(24_576, exactly(768, 256), 589_824),
            Self::AvatarOriginal => new_limits(1_048_576, at_most(1024, 1024), 3_145_728),
            Self::BannerOriginal => new_limits(2_097_152, at_most(1800, 600), 3_240_000),
            Self::LinkPreview => new_limits(12_288, at_most(320, 320), 307_200),
        }
    }
}

pub(super) const fn exactly(width: u32, height: u32) -> DimensionRule {
    DimensionRule::Exactly { width, height }
}

pub(super) const fn at_most(width: u32, height: u32) -> DimensionRule {
    DimensionRule::AtMost { width, height }
}

pub(super) const fn new_limits(
    maximum_file_bytes: usize,
    dimensions: DimensionRule,
    maximum_decoded_bytes: usize,
) -> ReceivedLimits {
    ReceivedLimits {
        maximum_file_bytes,
        dimensions,
        maximum_decoded_bytes,
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
//! Why a profile could not be signed or read. No variant carries a name, a bio or a picture byte.

use pigeon_crypto::error::{CryptoError, RecordError};
use pigeon_image::webp::ReceivedWebpError;

use super::PictureSlot;
use crate::error::CoreError;

/// What can refuse a profile before it is signed or shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProfileRecordError {
    /// A thumbnail of the profile being signed is not a simple lossy WebP of its slot.
    #[error("the {slot} thumbnail is not an acceptable picture")]
    Picture {
        /// The slot of the refused thumbnail.
        slot: PictureSlot,
        /// The refusal of the picture check.
        #[source]
        source: ReceivedWebpError,
    },
    /// The record rules refused the profile: size, text, caps, account, version, pin or a
    /// signature.
    #[error(transparent)]
    Record(#[from] RecordError),
    /// The keys of the own account could not be made.
    #[error(transparent)]
    Core(#[from] CoreError),
    /// A private key could not be derived.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

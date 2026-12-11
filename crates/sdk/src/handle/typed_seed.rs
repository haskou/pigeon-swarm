// SPDX-License-Identifier: AGPL-3.0-only
//! The seed a user typed from the paper copy, on its way to `check_paper_seed`.

use zeroize::Zeroizing;

use super::typed_text::bounded_wiping_copy;

/// The text a user typed from the paper copy of the seed: 64 characters, or 80
/// with the check letters, with any separators. It is not read here: the owner
/// thread hands it by value to `check_paper_seed` of `pigeon_crypto`, which
/// parses it and wipes it.
///
/// It crosses the channel as a `wire_secret` type: no `Debug`, `Display`,
/// `Clone` or `Serialize`, so no log line prints the seed, and its buffer is
/// wiped on drop.
pub struct TypedSeed(Zeroizing<String>);

/// Why a [`TypedSeed`] was refused. It carries no byte of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TypedSeedError {
    /// The text is longer than `MAX_CODE_INPUT_BYTES` of `linking_code`.
    #[error("the text is longer than any typed seed")]
    TooLong,
}

impl TypedSeed {
    /// The seed `typed`, copied as typed into a buffer of its exact size.
    ///
    /// # Errors
    /// [`TypedSeedError::TooLong`] above `MAX_CODE_INPUT_BYTES` (1 024 bytes,
    /// room for the 80 characters with separators); nothing is copied then.
    pub fn new(typed: &str) -> Result<Self, TypedSeedError> {
        bounded_wiping_copy(typed)
            .map(Self)
            .ok_or(TypedSeedError::TooLong)
    }

    /// The wiping buffer of the text, given by value to the check that
    /// consumes it.
    pub(super) fn into_text(self) -> Zeroizing<String> {
        self.0
    }
}

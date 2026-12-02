// SPDX-License-Identifier: AGPL-3.0-only
//! The size class a device-bound blob is sealed for.

use pigeon_core::payload::SizeClass as CoreSizeClass;

/// The size class a device-bound blob is sealed for, chosen by the caller of the seal: each class
/// sets the smallest padded size of a plain ratchet message (spec section 4.5.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SizeClass {
    /// A blob written to a mailbox with `Put`: the smallest padded size that holds the envelope.
    MailboxPut,
    /// A blob left in the intro queue of a device: padded to at least the 16 KiB bucket.
    IntroQueue,
}

impl SizeClass {
    /// The class as the lower crates hold it.
    pub(crate) const fn to_core(self) -> CoreSizeClass {
        match self {
            Self::MailboxPut => CoreSizeClass::MailboxPut,
            Self::IntroQueue => CoreSizeClass::IntroQueue,
        }
    }
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: AGPL-3.0-only
//! The key protection of a profile as the SDK shows it: the types the client
//! reads and the entries it calls (ADR 0008 sections 2.3, 2.7 and 2.10; spec
//! section 3.15.7). Everything that creates, unlocks or re-wraps a root key, asks
//! the T1 store or edits the attempt list is in `pigeon-key-protection`, the one
//! crate that holds the root key; this module maps its errors and types onto
//! the profile's.

use super::Profile;

mod class;
mod protection_offer;
mod remove_anyway;
mod try_anyway;
mod unlock_hint;

pub use class::{MemoryShortfall, UnlockRefusal};
pub use pigeon_crypto::local_protection::PasswordRule;
pub use pigeon_crypto::local_protection::protection::{
    ClaimedProtection, Protection, ProtectionLevel, UnlockMode,
};
pub use pigeon_key_protection::{
    class::{KeyStoreClass, SetUpRefusal},
    remove_anyway::{ForgetOutcome, ForgetReport},
    tier::FirstRunChoice,
};
pub use protection_offer::{ProtectionOffer, TierOffer};
pub use remove_anyway::{ForgetError, forget_key_store_attempts};
pub use try_anyway::TryAnyway;
pub use unlock_hint::UnlockHint;

impl Profile {
    /// How the root key of this profile is protected: the level and mode of
    /// the wrap whose tag verified when this profile was opened or created,
    /// never a re-read of the key file nor a selection. What the client tells
    /// the user (ADR 0008 section 2.3 rules 5 and 6); a password change keeps
    /// the kind and the mode.
    #[must_use]
    pub const fn protection(&self) -> Protection {
        self.protection
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
//! The one place that decides how a profile's root key is protected (ADR 0008
//! sections 2.3, 2.7 and 2.10; spec section 3.15.7). Private to the crate, and
//! the only product caller of the crypto functions that create, unlock and
//! re-wrap a root key, of the T1 store's `available` and `prepare_locator`, and
//! of the attempt-list steps; the bans of `crates/sdk/clippy.toml` hold every
//! other site out, so no path can write a lower tier than the selection gives
//! or remove a credential-store item. A key file that names the failed set-up's
//! item makes it live, so its entry is dropped, never the item.

use super::Profile;

// The negative control of the ban on `draft_root_key`, a crate-private function
// that no example can reach: compiled only for the tests with the
// `lint-negative-controls` feature, which only `tests/key_protection_bans.rs`
// turns on, on the command line.
#[cfg(all(test, feature = "lint-negative-controls"))]
mod ban_control;
mod change;
mod class;
mod clean_up;
mod plan;
mod protection_offer;
mod remove_anyway;
mod set_up;
mod staged;
mod tier;
mod unlock;
mod unlock_hint;

#[cfg(test)]
pub(super) use change::rewrap_root_key;
pub(super) use change::{PasswordChange, change_password};
pub use class::{KeyStoreClass, SetUpRefusal};
pub(super) use clean_up::clean_up_key_store;
#[cfg(test)]
pub(crate) use clean_up::clean_up_under_lock;
pub(crate) use clean_up::{
    Clearing, ClearingError, clear_a_leftover_key_file, clear_incomplete_creation, find_a_leftover,
};
pub use pigeon_crypto::local_protection::PasswordRule;
pub use pigeon_crypto::local_protection::protection::{
    ClaimedProtection, Protection, ProtectionLevel, UnlockMode,
};
pub(super) use plan::check_first_run;
pub use protection_offer::{ProtectionOffer, TierOffer};
pub use remove_anyway::{ForgetError, ForgetOutcome, ForgetReport, forget_key_store_attempts};
pub(in crate::profile) use set_up::write_new_key_files;
pub(crate) use set_up::{DraftKeys, begin_linked_t1, draft_root_key};
pub(crate) use staged::{Failed, KeyFileTier, Left, NewKeys, StagedFailure, create_staged};
pub use tier::FirstRunChoice;
pub(super) use unlock::unlock_root_key;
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

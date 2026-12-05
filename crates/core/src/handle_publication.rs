// SPDX-License-Identifier: AGPL-3.0-only
//! What a user's choice of username and findability asks a device to publish
//! (spec 3.6.4 "Publication is chosen by the user, per network" and spec 3.6.5
//! "Rename"): the three publication states, the rename limit and the steps that
//! lead from what a network holds now to what the user wants. No store and no
//! clock here, and one signing function, [`sign_step`]; the sdk reads the
//! clock and the own record, calls [`plan`] (or [`plan_renewal`], before the
//! 90-day expiry) and sends each [`HandleStep`] that [`sign_step`] signed.
//!
//! The checks of [`plan`] run in a fixed order, cheapest first: 1 the name is
//! not reserved ([`PublicationRefusal::ReservedName`]); 2 nothing changes
//! ([`Plan::Unchanged`], so a repeated choice costs no version); 3 a rename
//! comes at least [`RENAME_INTERVAL_SECONDS`] after the current name was
//! published ([`PublicationRefusal::RenameTooSoon`]); 4 the steps, withdrawals
//! before entries.

use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_crypto::handle::name::{HandleName, ReservedNames};
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::handle_entry::HandleEntryDraft;
use pigeon_proto::handle_entry::HandleKind;
use pigeon_proto::identity_records::NetworkId;

use crate::account::Account;
use crate::error::CoreError;

mod renewal;

pub use self::renewal::{
    SECONDS_PER_DAY, held_entries_from, next_renewal, plan_renewal, renew_due,
};

/// One rename per 24 hours (spec 3.6.5, "Rename limit").
pub const RENAME_INTERVAL_SECONDS: u64 = 24 * 60 * 60;

/// How findable the user is in one network (spec 3.6.4, three states). The
/// default of a new network is [`PublicationState::NotPublished`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PublicationState {
    /// State 1: no `HandleEntry` is written in the network.
    #[default]
    NotPublished,
    /// State 2: the entry is under the full-handle key only.
    FullHandleOnly,
    /// State 3: the entry is under the full-handle key and the name key.
    FindableByName,
}

impl PublicationState {
    /// The state of an entry that sits under exactly `keys`. A name key without
    /// a full-handle key is no state of the user's choice and reads as state 1.
    #[must_use]
    pub const fn of_keys(keys: IndexKeys) -> Self {
        match (keys.full_handle, keys.name) {
            (true, true) => Self::FindableByName,
            (true, false) => Self::FullHandleOnly,
            (false, _) => Self::NotPublished,
        }
    }

    /// The index keys an entry sits under in this state.
    #[must_use]
    pub const fn keys(self) -> IndexKeys {
        match self {
            Self::NotPublished => IndexKeys {
                full_handle: false,
                name: false,
            },
            Self::FullHandleOnly => IndexKeys {
                full_handle: true,
                name: false,
            },
            Self::FindableByName => IndexKeys {
                full_handle: true,
                name: true,
            },
        }
    }
}

/// A set of the two index kinds of a handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexKeys {
    /// The full-handle key.
    pub full_handle: bool,
    /// The name key.
    pub name: bool,
}

impl IndexKeys {
    /// No key.
    pub const NONE: Self = Self {
        full_handle: false,
        name: false,
    };

    /// Whether no key is in the set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        !self.full_handle && !self.name
    }

    /// The keys of `self` that `other` lacks.
    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self {
            full_handle: self.full_handle && !other.full_handle,
            name: self.name && !other.name,
        }
    }

    /// The kinds in the set, full-handle first.
    #[must_use]
    pub fn kinds(self) -> Vec<IndexKind> {
        let mut kinds = Vec::with_capacity(2);
        if self.full_handle {
            kinds.push(IndexKind::FullHandle);
        }
        if self.name {
            kinds.push(IndexKind::Name);
        }
        kinds
    }
}

/// A name in a state: the last one the account used in a network, or what the
/// user wants it to be. A name in `NotPublished` holds no entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    /// The canonical name.
    pub name: HandleName,
    /// How findable it is.
    pub state: PublicationState,
}

/// One signed publication: a record of `kind` for `name`, put under `keys`.
/// Each step takes the next `version` of the account in the network (spec
/// 3.6.4), and a record signed once is sent under every key of the step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleStep {
    /// An entry, or a withdrawal of the old name.
    pub kind: HandleKind,
    /// The name the record carries.
    pub name: HandleName,
    /// The index keys the record is put under.
    pub keys: IndexKeys,
}

impl HandleStep {
    /// What the account's record in the network says once this step is
    /// published, after `before` (the last name and state): an entry adds its
    /// keys to the ones the same name already holds, a withdrawal takes its
    /// keys away. The name is the step's, also when nothing is left under it.
    #[must_use]
    pub fn after(&self, before: Option<&Published>) -> Published {
        let held = before
            .filter(|published| published.name == self.name)
            .map_or(IndexKeys::NONE, |published| published.state.keys());
        let keys = match self.kind {
            HandleKind::Entry => IndexKeys {
                full_handle: held.full_handle || self.keys.full_handle,
                name: held.name || self.keys.name,
            },
            HandleKind::Withdrawal => held.without(self.keys),
        };
        Published {
            name: self.name.clone(),
            state: PublicationState::of_keys(keys),
        }
    }
}

/// What [`plan`] decides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Plan {
    /// The network already holds what the user wants.
    Unchanged,
    /// Publish these steps in order.
    Steps(Vec<HandleStep>),
}

/// Why a change is refused. No name or key in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PublicationRefusal {
    /// The wanted name is on the reserved list (spec 3.6.3).
    #[error("the username is reserved")]
    ReservedName,
    /// The current name was published less than 24 hours ago.
    #[error("a username can be changed once in 24 hours")]
    RenameTooSoon {
        /// Unix time in seconds from which a rename is allowed.
        available_at: u64,
    },
}

/// Whether a rename is allowed `now`, given the `published_at` of the entry
/// that introduced the current name: a first name is never limited, and a clock
/// that stands before that time counts as too early (spec 3.6.5, "Rename
/// limit").
///
/// # Errors
/// [`PublicationRefusal::RenameTooSoon`] with the time it is allowed.
pub const fn rename_allowed(
    current_name_published_at: Option<u64>,
    now: u64,
) -> Result<(), PublicationRefusal> {
    let Some(published_at) = current_name_published_at else {
        return Ok(());
    };
    let available_at = published_at.saturating_add(RENAME_INTERVAL_SECONDS);
    if now >= available_at {
        Ok(())
    } else {
        Err(PublicationRefusal::RenameTooSoon { available_at })
    }
}

/// The steps that lead a network from `current` (the last name and state the
/// account used there, `None` before the first) to `wanted`, or why they are
/// refused. `current_name_published_at` is the `published_at` of the entry that
/// introduced the current name.
///
/// A name in state 1 writes nothing. Within one name a state change writes only
/// what changed: leaving state 3 withdraws the name-key entry and leaves the
/// full-handle entry alone, and entering state 3 adds the name-key entry. A
/// rename, an entry under a name other than the last one used (also after the
/// last one was unpublished), withdraws the old name under every key it still
/// holds and then publishes the new name under every key of its state (spec
/// 3.6.5).
///
/// # Errors
/// [`PublicationRefusal`] for a reserved name or a rename inside the interval.
pub fn plan(
    current: Option<&Published>,
    current_name_published_at: Option<u64>,
    wanted: &Published,
    reserved: &ReservedNames,
    now: u64,
) -> Result<Plan, PublicationRefusal> {
    let held = current.map_or(IndexKeys::NONE, |held| held.state.keys());
    let wanted_keys = wanted.state.keys();
    if !wanted_keys.is_empty() && reserved.check(&wanted.name).is_err() {
        return Err(PublicationRefusal::ReservedName);
    }
    if (held.is_empty() && wanted_keys.is_empty()) || current == Some(wanted) {
        return Ok(Plan::Unchanged);
    }
    let same_name = current.is_some_and(|last| last.name == wanted.name);
    if !wanted_keys.is_empty() && current.is_some() && !same_name {
        rename_allowed(current_name_published_at, now)?;
    }
    let mut steps = Vec::with_capacity(2);
    if let Some(last) = current.filter(|_| !held.is_empty()) {
        let kept = if same_name {
            wanted_keys
        } else {
            IndexKeys::NONE
        };
        let withdrawn = held.without(kept);
        if !withdrawn.is_empty() {
            steps.push(HandleStep {
                kind: HandleKind::Withdrawal,
                name: last.name.clone(),
                keys: withdrawn,
            });
        }
    }
    let present = if same_name { held } else { IndexKeys::NONE };
    let added = wanted_keys.without(present);
    if !added.is_empty() {
        steps.push(HandleStep {
            kind: HandleKind::Entry,
            name: wanted.name.clone(),
            keys: added,
        });
    }
    Ok(Plan::Steps(steps))
}

/// Signs `step` for `account` in `network_id` as `version`, at the device time `now`: one
/// record, sent under every key of the step. The version is the account's next in the network
/// (the caller keeps the highest it signed, so a version is never signed twice).
///
/// # Errors
/// [`CoreError::Crypto`] when a key cannot be derived;
/// [`CoreError::HandleEntry`] with the cause when the signer refuses the entry.
pub fn sign_step(
    account: &Account,
    step: &HandleStep,
    network_id: &NetworkId,
    version: u64,
    now: u64,
) -> Result<Vec<u8>, CoreError> {
    let identity = account.identity()?;
    let identity_pq = account.identity_pq()?;
    let signer = RecordSigner::new(&identity, &identity_pq)?;
    // With no replaced record the signer fails only if a library refuses to sign.
    Ok(signer.handle_entry(&HandleEntryDraft {
        kind: step.kind,
        name: &step.name,
        network_id,
        version,
        clock_now: now,
        supersedes: None,
    })?)
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: AGPL-3.0-only
//! What a user's choice of username and findability asks a device to publish
//! (spec 3.6.4 "Publication is chosen by the user, per network" and spec 3.6.5
//! "Rename"): the three publication states, the name a node may still hold
//! ([`HeldName`]), the rename limit and the steps that lead from it to what the
//! user wants. No store and no clock here, and one signing function,
//! [`sign_step`]; the sdk reads the clock and the own record, calls [`plan`] (or
//! [`plan_renewal`]) and sends each [`HandleStep`] that [`sign_step`] signed.
//!
//! [`plan`] decides in a fixed order: the name is not reserved
//! ([`PublicationRefusal::ReservedName`]); nothing changes
//! ([`Plan::Unchanged`], so a repeated choice costs no version); a rename comes
//! at least [`RENAME_INTERVAL_SECONDS`] after the current name was published
//! ([`PublicationRefusal::RenameTooSoon`]); withdrawals before entries.

use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_crypto::handle::name::{HandleName, ReservedNames};
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::handle_entry::HandleEntryDraft;
use pigeon_proto::handle_entry::{HandleKind, SECONDS_PER_DAY};
use pigeon_proto::identity_records::NetworkId;

use crate::account::Account;
use crate::error::CoreError;

mod held_name;
mod renewal;

pub use self::held_name::HeldName;
pub use self::renewal::{held_entries_from, next_renewal, plan_renewal, renew_due};

/// One rename per 24 hours (spec 3.6.5, "Rename limit").
pub const RENAME_INTERVAL_SECONDS: u64 = SECONDS_PER_DAY;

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
    /// How an account is found when a node holds its entry under exactly `keys`.
    /// The name key makes it findable by name, also with no full-handle key.
    #[must_use]
    pub const fn of_keys(keys: IndexKeys) -> Self {
        match (keys.full_handle, keys.name) {
            (_, true) => Self::FindableByName,
            (true, false) => Self::FullHandleOnly,
            (false, false) => Self::NotPublished,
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

    /// The key of `kind` alone.
    #[must_use]
    pub const fn only(kind: IndexKind) -> Self {
        match kind {
            IndexKind::FullHandle => Self {
                full_handle: true,
                name: false,
            },
            IndexKind::Name => Self {
                full_handle: false,
                name: true,
            },
        }
    }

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

    /// The keys that are in both sets.
    #[must_use]
    pub const fn common(self, other: Self) -> Self {
        Self {
            full_handle: self.full_handle && other.full_handle,
            name: self.name && other.name,
        }
    }

    /// The keys that are in `self`, in `other` or in both.
    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self {
            full_handle: self.full_handle || other.full_handle,
            name: self.name || other.name,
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

/// The name a user wants in a network and how findable it is to be. What a node
/// may hold is a [`HeldName`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    /// The canonical name.
    pub name: HandleName,
    /// How findable it is.
    pub state: PublicationState,
}

/// One publication of `kind` for `name`: one signed record for each key of
/// `keys`, all with the same version, the next of the account in the network
/// (spec 3.6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleStep {
    /// An entry, or a withdrawal of the old name.
    pub kind: HandleKind,
    /// The name the records carry.
    pub name: HandleName,
    /// The index keys that get a record.
    pub keys: IndexKeys,
}

impl HandleStep {
    /// What the own record says from the moment this step is signed, after
    /// `before`. An entry adds its keys to the choice and to what a node may
    /// hold. A withdrawal takes its keys out of the choice only: a node may hold
    /// the entry until the withdrawal is settled ([`HeldName::without`]).
    #[must_use]
    pub fn after(&self, before: Option<&HeldName>) -> HeldName {
        let same = before
            .filter(|held| *held.name() == self.name)
            .cloned()
            .unwrap_or_else(|| {
                HeldName::limited(self.name.clone(), IndexKeys::NONE, IndexKeys::NONE)
            });
        match self.kind {
            HandleKind::Entry => HeldName::limited(
                self.name.clone(),
                same.wanted().with(self.keys),
                same.held().with(self.keys),
            ),
            HandleKind::Withdrawal => same.not_wanting(self.keys),
        }
    }

    /// Whether this step is an entry for a name other than the one `before` holds. With no name
    /// before it, every entry is one.
    #[must_use]
    pub fn introduces_name(&self, before: Option<&HeldName>) -> bool {
        self.kind == HandleKind::Entry && before.is_none_or(|held| *held.name() != self.name)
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

/// The Unix time in seconds from which a rename is allowed, given the
/// `published_at` of the entry that introduced the current name; `None` when
/// there is no such time, so that nothing limits the next name.
#[must_use]
pub const fn next_rename(current_name_published_at: Option<u64>) -> Option<u64> {
    match current_name_published_at {
        Some(published_at) => Some(published_at.saturating_add(RENAME_INTERVAL_SECONDS)),
        None => None,
    }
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
    let Some(available_at) = next_rename(current_name_published_at) else {
        return Ok(());
    };
    if now >= available_at {
        Ok(())
    } else {
        Err(PublicationRefusal::RenameTooSoon { available_at })
    }
}

/// The step that takes back what `wanted` leaves out of the entries a node may
/// hold of `current`: every key for a name that is to be not published, the name
/// key for one that is to be found by its full handle only. `None` when nothing
/// is taken back, and for a rename, whose withdrawal is a step of [`plan`].
#[must_use]
pub fn plan_withdrawal(current: Option<&HeldName>, wanted: &Published) -> Option<HandleStep> {
    let held = current.filter(|held| !renames(held, wanted))?;
    withdrawal(held, held.held().without(wanted.state.keys()))
}

/// Refuses a name of the reserved list that `wanted` would publish.
///
/// # Errors
/// [`PublicationRefusal::ReservedName`].
pub fn refuse_reserved(
    wanted: &Published,
    reserved: &ReservedNames,
) -> Result<(), PublicationRefusal> {
    if wanted.state != PublicationState::NotPublished && reserved.check(&wanted.name).is_err() {
        return Err(PublicationRefusal::ReservedName);
    }
    Ok(())
}

/// Whether `wanted` puts another name in the place of `held`.
fn renames(held: &HeldName, wanted: &Published) -> bool {
    wanted.state != PublicationState::NotPublished && *held.name() != wanted.name
}

/// The withdrawal of the name of `held` under `keys`, or `None` for no key.
fn withdrawal(held: &HeldName, keys: IndexKeys) -> Option<HandleStep> {
    (!keys.is_empty()).then(|| HandleStep {
        kind: HandleKind::Withdrawal,
        name: held.name().clone(),
        keys,
    })
}

/// The keys the entry of `wanted` goes under when `same` is what a node may hold
/// of that name: the ones that are missing. Over a key that was withdrawn and is
/// not settled it goes under every wanted key, so it renews what is there.
fn entry_keys(same: Option<&HeldName>, wanted: &Published) -> IndexKeys {
    let keys = wanted.state.keys();
    match same {
        Some(held) if held.unwanted().common(keys).is_empty() => keys.without(held.wanted()),
        Some(_) | None => keys,
    }
}

/// The steps that lead a network from `current` (the last name the account used
/// there, `None` before the first) to `wanted`, or why they are refused.
/// `current_name_published_at` is the `published_at` of the entry that introduced
/// the current name.
///
/// A name in state 1 writes nothing. Within one name a state change writes only
/// what changed: leaving state 3 withdraws the name-key entry and leaves the
/// full-handle entry alone, and entering state 3 adds the name-key entry. A
/// rename, an entry under a name other than the last one used (also after the
/// last one was unpublished), withdraws the old name under every key a node may
/// hold and then publishes the new name under every key of its state (spec
/// 3.6.5).
///
/// # Errors
/// [`PublicationRefusal`] for a reserved name or a rename inside the interval.
pub fn plan(
    current: Option<&HeldName>,
    current_name_published_at: Option<u64>,
    wanted: &Published,
    reserved: &ReservedNames,
    now: u64,
) -> Result<Plan, PublicationRefusal> {
    refuse_reserved(wanted, reserved)?;
    let renamed = current.filter(|held| renames(held, wanted));
    let taken_back = match renamed {
        Some(old) => withdrawal(old, old.held()),
        None => plan_withdrawal(current, wanted),
    };
    let same = current.filter(|held| *held.name() == wanted.name);
    let added = entry_keys(same, wanted);
    let entry = (!added.is_empty()).then(|| HandleStep {
        kind: HandleKind::Entry,
        name: wanted.name.clone(),
        keys: added,
    });
    let steps: Vec<HandleStep> = taken_back.into_iter().chain(entry).collect();
    if steps.is_empty() {
        return Ok(Plan::Unchanged);
    }
    if renamed.is_some() {
        rename_allowed(current_name_published_at, now)?;
    }
    Ok(Plan::Steps(steps))
}

/// Signs `step` for `account` in `network_id` as `version`, at the device time `now`: one
/// record per key of the step, full-handle first. The version is the account's next in the
/// network (the caller keeps the highest it signed, so a version is signed once per key).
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
) -> Result<Vec<Vec<u8>>, CoreError> {
    let identity = account.identity()?;
    let identity_pq = account.identity_pq()?;
    let signer = RecordSigner::new(&identity, &identity_pq)?;
    let sign = |index| {
        // With no replaced record the signer fails only if a library refuses to sign.
        signer.handle_entry(&HandleEntryDraft {
            kind: step.kind,
            index,
            name: &step.name,
            network_id,
            version,
            clock_now: now,
            supersedes: None,
        })
    };
    let records = step.keys.kinds().into_iter().map(sign);
    Ok(records.collect::<Result<_, _>>()?)
}

#[cfg(test)]
mod tests;

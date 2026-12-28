// SPDX-License-Identifier: AGPL-3.0-only
//! What the flow keeps across its steps. Public data and choices of the
//! person only: no password, no seed, no typed group.

use super::notices::Notices;
use crate::port::chat::ContactName;
use crate::port::first_run::{AccountNumber, GiveUpCause, LowerTierChoice, NodeAddress, Tier};
use crate::port::username::TypedName;

/// What happened to a seed of this flow before the one the gate is about to
/// show. The gate says so, because notes of an earlier seed are worthless.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedHistory {
    /// No seed was shown yet.
    First,
    /// A seed was shown and then discarded: a group that did not match, a
    /// start again, or a creation that failed.
    Discarded,
    /// A seed was shown and the setup was stopped.
    Interrupted,
    /// The unlock found what an unfinished setup left. That was a new account or
    /// a restore, and the folder does not say which: the notes can be of the seed
    /// of an account that exists.
    LeftAtUnlock,
}

/// What the steps of this run of the flow lead to. The node step serves all of
/// them, the protect step the first two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setup {
    /// A new account.
    NewAccount,
    /// The account of a recovery seed the person has.
    Restore,
    /// The rest of a restore that stopped half way in this folder. The profile
    /// is made and its password is known, so no step asks for a new one.
    StoppedRestore,
    /// The end of such a restore, which can never be finished: the person wants to
    /// delete it, for this cause. The question comes once its account was found.
    GivingUp(GiveUpCause),
}

/// Which password opens the account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PasswordDoubt {
    /// The one the person knows as theirs.
    #[default]
    Settled,
    /// A change of the password may have been made: the new one is tried first,
    /// then the old one.
    MayHaveChanged,
}

/// What the unlock screen says about the lock that led to it. It is held in the
/// memory of the app only.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LockNote {
    /// A message the person had not sent was dropped with the lock.
    pub draft_dropped: bool,
    /// A send had no answer at the press of the lock, or one that does not say
    /// whether its message went out.
    pub send_unanswered: bool,
    /// This device was removed from the account.
    pub removed: bool,
    /// Which password opens the account.
    pub password: PasswordDoubt,
    /// The own display name of the account that was locked, cut short. `None`
    /// for an account without one and after a removal of this device.
    pub name: Option<ContactName>,
}

/// What a deletion that ended took from this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deleted {
    /// The data of the open account.
    Account,
    /// The key file that was alone in the folder. Nothing is known about the
    /// messages file: it may only have been moved.
    Remains,
}

/// The facts of one run of the flow that outlive a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// What the steps lead to.
    pub(super) setup: Setup,
    /// The node of the account in this run of the flow: the one the person
    /// chose, or the one an opened account keeps. A lock forgets it.
    pub(super) node: Option<NodeAddress>,
    /// Whether the person chose password-only protection for the case that
    /// the key store cannot answer. It changes only by that explicit choice.
    pub(super) lower_tier: LowerTierChoice,
    /// What happened to an earlier seed.
    pub(super) seed_history: SeedHistory,
    /// The warning about a space at an end of the password was shown once.
    pub(super) edge_space_warned: bool,
    /// The protection of the profile. Known only once the profile exists.
    pub(super) tier: Option<Tier>,
    /// The protection the device offered when the protect step opened. Shown
    /// on that step only; the creation selects the protection again.
    pub(super) offered_tier: Option<Tier>,
    /// The account number. Known only once the account is open.
    pub(super) account_number: Option<AccountNumber>,
    /// The username the person typed for the new account, for the page that
    /// publishes it. Kept in memory only: a lock forgets it.
    pub(super) typed_username: Option<TypedName>,
    /// The app was locked and the flow starts again on the unlock gate. Gone
    /// once an unlock opens the account.
    pub(super) locked: Option<LockNote>,
    /// The notices about the own devices. They end with the open account.
    pub(super) notices: Notices,
    /// What was just deleted from this device. The welcome says so, until the
    /// setup of another account begins.
    pub(super) deleted: Option<Deleted>,
}

impl Session {
    /// The session of a flow that starts.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            setup: Setup::NewAccount,
            node: None,
            lower_tier: LowerTierChoice::FollowSelection,
            seed_history: SeedHistory::First,
            edge_space_warned: false,
            tier: None,
            offered_tier: None,
            account_number: None,
            typed_username: None,
            locked: None,
            notices: Notices::none(),
            deleted: None,
        }
    }

    /// The session of a flow that starts again after the app was locked.
    pub(super) fn after_lock(note: LockNote) -> Self {
        Self {
            locked: Some(note),
            ..Self::new()
        }
    }

    /// The session of a flow that starts again after `deleted` was deleted.
    pub(super) fn after_deletion(deleted: Deleted) -> Self {
        Self {
            deleted: Some(deleted),
            ..Self::new()
        }
    }

    /// What was just deleted from this device.
    #[must_use]
    pub const fn deleted(&self) -> Option<Deleted> {
        self.deleted
    }

    /// What the unlock screen says about the lock that led to it.
    #[must_use]
    pub const fn lock_note(&self) -> Option<&LockNote> {
        self.locked.as_ref()
    }

    /// This session once the way leads off the unlock gate with no account
    /// opened: the name of the account that was locked is let go of.
    pub(super) fn without_the_name(&self) -> Self {
        let mut session = self.clone();
        if let Some(note) = &mut session.locked {
            note.name = None;
        }
        session
    }

    /// This session once an unlock opened the account.
    pub(super) fn unlocked(&self) -> Self {
        Self {
            locked: None,
            ..self.clone()
        }
    }

    /// What the steps of this run lead to.
    #[must_use]
    pub const fn setup(&self) -> Setup {
        self.setup
    }

    /// This session on the way to `setup`.
    pub(super) fn leading_to(&self, setup: Setup) -> Self {
        Self {
            setup,
            deleted: None,
            ..self.clone()
        }
    }

    /// The node the person chose, once an address was accepted.
    #[must_use]
    pub const fn node(&self) -> Option<&NodeAddress> {
        self.node.as_ref()
    }

    /// The choice for a key store that cannot answer.
    #[must_use]
    pub const fn lower_tier(&self) -> LowerTierChoice {
        self.lower_tier
    }

    /// What happened to an earlier seed.
    #[must_use]
    pub const fn seed_history(&self) -> SeedHistory {
        self.seed_history
    }

    /// Whether the warning about a space at an end of the password was shown.
    #[must_use]
    pub const fn edge_space_warned(&self) -> bool {
        self.edge_space_warned
    }

    /// The protection of the profile, once the profile exists.
    #[must_use]
    pub const fn tier(&self) -> Option<Tier> {
        self.tier
    }

    /// The protection the device offered when the protect step opened, once
    /// the backend answered.
    #[must_use]
    pub const fn offered_tier(&self) -> Option<Tier> {
        self.offered_tier
    }

    /// The account number, once the account is open.
    #[must_use]
    pub const fn account_number(&self) -> Option<&AccountNumber> {
        self.account_number.as_ref()
    }

    /// The username typed for the new account, once the names step ended.
    #[must_use]
    pub const fn typed_username(&self) -> Option<&TypedName> {
        self.typed_username.as_ref()
    }

    /// This session with the username `typed` for the new account.
    pub(super) fn with_typed_username(&self, typed: TypedName) -> Self {
        Self {
            typed_username: Some(typed),
            ..self.clone()
        }
    }

    /// The notices about the own devices.
    #[must_use]
    pub const fn notices(&self) -> &Notices {
        &self.notices
    }

    /// The session after the setup was stopped: the backend dropped the
    /// password and the seed, so the choices that belong to them start again.
    /// The node stays.
    pub(super) fn after_stop(&self, seed_history: SeedHistory) -> Self {
        Self {
            setup: Setup::NewAccount,
            node: self.node.clone(),
            lower_tier: LowerTierChoice::FollowSelection,
            seed_history,
            edge_space_warned: false,
            tier: None,
            offered_tier: None,
            account_number: None,
            typed_username: None,
            locked: None,
            notices: Notices::none(),
            deleted: None,
        }
    }

    /// This session with no offered protection: a new offer is read next.
    pub(super) fn without_offer(&self) -> Self {
        Self {
            offered_tier: None,
            ..self.clone()
        }
    }

    /// This session once the person chose the password alone, for the case that
    /// the key store cannot answer. The level that was offered before the store
    /// stopped answering is no longer the one this profile gets, so it goes. Only
    /// this sets the choice.
    pub(super) fn with_the_password_alone(&self) -> Self {
        Self {
            lower_tier: LowerTierChoice::PasswordOnlyIfStoreCannotAnswer,
            ..self.without_offer()
        }
    }

    /// This session with `seed_history`.
    pub(super) fn with_seed_history(&self, seed_history: SeedHistory) -> Self {
        Self {
            seed_history,
            ..self.clone()
        }
    }
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

/// A session a test builds field by field, to draw or to start from any state.
#[cfg(test)]
impl Session {
    /// This session with the node `node`.
    #[must_use]
    pub(crate) fn node_set(mut self, node: NodeAddress) -> Self {
        self.node = Some(node);
        self
    }

    /// This session on the way to `setup`.
    #[must_use]
    pub(crate) const fn setup_set(mut self, setup: Setup) -> Self {
        self.setup = setup;
        self
    }

    /// This session with the lower-tier choice `choice`.
    #[must_use]
    pub(crate) const fn lower_tier_set(mut self, choice: LowerTierChoice) -> Self {
        self.lower_tier = choice;
        self
    }

    /// This session with the seed history `history`.
    #[must_use]
    pub(crate) const fn seed_history_set(mut self, history: SeedHistory) -> Self {
        self.seed_history = history;
        self
    }

    /// This session after the warning about a space was shown.
    #[must_use]
    pub(crate) const fn edge_space_warned_set(mut self) -> Self {
        self.edge_space_warned = true;
        self
    }

    /// This session with the protection `tier`.
    #[must_use]
    pub(crate) const fn tier_set(mut self, tier: Tier) -> Self {
        self.tier = Some(tier);
        self
    }

    /// This session with the offered protection `tier`.
    #[must_use]
    pub(crate) const fn offered_tier_set(mut self, tier: Tier) -> Self {
        self.offered_tier = Some(tier);
        self
    }

    /// This session after a lock that left the note `note`.
    #[must_use]
    pub(crate) fn locked_set(mut self, note: LockNote) -> Self {
        self.locked = Some(note);
        self
    }

    /// This session with the account number `number`.
    #[must_use]
    pub(crate) fn account_number_set(mut self, number: AccountNumber) -> Self {
        self.account_number = Some(number);
        self
    }

    /// This session with the username `typed` for the new account.
    #[must_use]
    pub(crate) fn typed_username_set(mut self, typed: TypedName) -> Self {
        self.typed_username = Some(typed);
        self
    }
}

/// How many times a part of the page was replaced. A screen uses it as a key: a
/// new value means a new element.
///
/// The flow has two. The one of the forms is the key of a form with a secret
/// field: a new value gives a new, empty form. The one of the Show controls
/// moves when a submit left the form, and what was typed, in the page: the
/// controls are new and closed then, over the same fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormGeneration(u64);

impl FormGeneration {
    /// The generation of a flow that starts.
    pub(super) const fn first() -> Self {
        Self(0)
    }

    /// The next generation.
    pub(super) const fn next(self) -> Self {
        Self(self.0.wrapping_add(1))
    }

    /// The number, for the key of an element.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }
}

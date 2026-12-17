// SPDX-License-Identifier: AGPL-3.0-only
//! What the flow keeps across its steps. Public data and choices of the
//! person only: no password, no seed, no typed group.

use crate::port::first_run::{AccountNumber, LowerTierChoice, NodeAddress, Tier};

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
}

/// The facts of one run of the flow that outlive a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// The node the person chose. Kept for this run of the program only.
    // Not built yet: saving the address is the settings file.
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
}

impl Session {
    /// The session of a flow that starts.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            node: None,
            lower_tier: LowerTierChoice::FollowSelection,
            seed_history: SeedHistory::First,
            edge_space_warned: false,
            tier: None,
            offered_tier: None,
            account_number: None,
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

    /// The session after the setup was stopped: the backend dropped the
    /// password and the seed, so the choices that belong to them start again.
    /// The node stays, and so does what happened to the seed.
    pub(super) fn after_stop(&self, seed_history: SeedHistory) -> Self {
        Self {
            node: self.node.clone(),
            lower_tier: LowerTierChoice::FollowSelection,
            seed_history,
            edge_space_warned: false,
            tier: None,
            offered_tier: None,
            account_number: None,
        }
    }

    /// This session with no offered protection: a new offer is read next.
    pub(super) fn without_offer(&self) -> Self {
        Self {
            offered_tier: None,
            ..self.clone()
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

    /// This session with the account number `number`.
    #[must_use]
    pub(crate) fn account_number_set(mut self, number: AccountNumber) -> Self {
        self.account_number = Some(number);
        self
    }
}

/// How many times the forms of the flow were replaced. A screen uses it as the
/// key of a form with a secret field: a new value means a new, empty form. It
/// moves on every submit of such a form, taken or refused, and on every change
/// of stage.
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

    /// The number, for the key of a form.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
//! The last name an account used in a network: what the person chose for it, and the keys under
//! which a node may still hold an entry of it (ADR 0030 section 3). The two are apart so that a
//! node that refuses a withdrawal never reads as a wish to be published. A withdrawal that is not
//! settled below is one that waits, or a key where the node holds the entry of another device.
//!
//! | choice | held | how it comes |
//! | --- | --- | --- |
//! | not published | none | never published, or the withdrawal is settled |
//! | full handle only | full | published |
//! | findable by name | full, name | published |
//! | findable by name | name | the node took the entry under the name key alone |
//! | not published | full | a withdrawal is not settled |
//! | not published | name | a withdrawal is not settled |
//! | not published | full, name | a withdrawal is not settled |
//! | full handle only | full, name | the withdrawal of the name key is not settled |

use pigeon_crypto::handle::name::HandleName;

use super::{IndexKeys, PublicationState};

/// The last name an account used in a network, in one of the eight rows of the module: the
/// choice is always the one that the held keys allow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldName {
    name: HandleName,
    choice: PublicationState,
    held: IndexKeys,
}

impl HeldName {
    /// `name` with the `choice` of the person and the keys a node may hold, or `None` for a pair
    /// that is none of the eight rows.
    #[must_use]
    pub fn new(name: HandleName, choice: PublicationState, held: IndexKeys) -> Option<Self> {
        let limited = Self::limited(name, choice.keys(), held);
        (limited.choice == choice).then_some(limited)
    }

    /// `name` held under `held`, with the choice that is left of the keys `chosen`: a key that no
    /// node may hold is in no choice.
    pub(super) fn limited(name: HandleName, chosen: IndexKeys, held: IndexKeys) -> Self {
        Self {
            name,
            choice: PublicationState::of_keys(chosen.common(held)),
            held,
        }
    }

    /// The canonical name.
    #[must_use]
    pub const fn name(&self) -> &HandleName {
        &self.name
    }

    /// What the person chose. No answer of a node widens it.
    #[must_use]
    pub const fn choice(&self) -> PublicationState {
        self.choice
    }

    /// The keys under which a node may hold an entry.
    #[must_use]
    pub const fn held(&self) -> IndexKeys {
        self.held
    }

    /// How people may find the account now, whatever the person asked last.
    #[must_use]
    pub const fn found(&self) -> PublicationState {
        PublicationState::of_keys(self.held)
    }

    /// The held keys the person wants.
    #[must_use]
    pub const fn wanted(&self) -> IndexKeys {
        self.held.common(self.choice.keys())
    }

    /// The held keys the person withdrew or another device published over: no entry is ever sent
    /// under them again unless the person publishes the name again.
    #[must_use]
    pub const fn unwanted(&self) -> IndexKeys {
        self.held.without(self.choice.keys())
    }

    /// The same name once `keys` are not wanted any more and still held: the person withdrew them,
    /// or a node holds an entry there that this device did not sign. Without the full handle
    /// nothing is wanted: the choice of the name key alone would read as the choice of both.
    #[must_use]
    pub fn not_wanting(&self, keys: IndexKeys) -> Self {
        let left = self.wanted().without(keys);
        let chosen = if left.full_handle {
            left
        } else {
            IndexKeys::NONE
        };
        Self::limited(self.name.clone(), chosen, self.held)
    }

    /// The same name once no node holds an entry of it under `keys`: a withdrawal is settled
    /// there, or an entry was refused.
    #[must_use]
    pub fn without(&self, keys: IndexKeys) -> Self {
        Self::limited(
            self.name.clone(),
            self.choice.keys(),
            self.held.without(keys),
        )
    }
}

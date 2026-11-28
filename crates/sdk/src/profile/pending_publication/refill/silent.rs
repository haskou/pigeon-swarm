// SPDX-License-Identifier: AGPL-3.0-only
//! The silent node: after an open's refill, a node of the opened network that
//! gave no answer for 30 days has all its keys stamped with the time of this
//! step, so the wipe of the retired list takes them 30 days later (ADR 0014
//! section 2.6.1). Run after the refill of the intro node and never when the
//! profile opens: the answer of the refill is what refreshes the time of the
//! last answer, and a node that answered is not silent.
//!
//! Only a step that sent a batch stamps, and only the nodes of its own network:
//! a step that sent nothing, and a node of a network that was not opened again,
//! stamp nothing, so their keys stay held until spent (at most the cap).

#[cfg(test)]
use std::cell::RefCell;

use pigeon_proto::identity_records::NetworkId;

use super::{RefillError, state::State};
use crate::profile::Profile;
use crate::profile::pending_publication::wipe_retired_prekeys;

#[cfg(test)]
thread_local! {
    /// The network and the `reached` flag of each call of
    /// [`Profile::settle_prekey_custody`] of this thread, so a test of the
    /// receiver can pin what its step hands over.
    static SETTLED: RefCell<Vec<(Vec<u8>, bool)>> = const { RefCell::new(Vec::new()) };
}

/// The calls of [`Profile::settle_prekey_custody`] made on this thread since
/// the last call of this function.
#[cfg(test)]
pub(crate) fn take_settled_calls() -> Vec<(Vec<u8>, bool)> {
    SETTLED.with(|calls| std::mem::take(&mut *calls.borrow_mut()))
}

impl Profile {
    /// The step after the open's mailbox and intro reads and the refill of the
    /// intro node: stamps the keys of the nodes of `network` silent for 30
    /// days, if `reached` (the step sent a batch to a node), then wipes the
    /// retired keys whose 30 days have passed. The wipe runs when the stamp
    /// fails. Never run when the profile opens: the answer of the refill must
    /// come first.
    ///
    /// # Errors
    /// The first of the errors of [`Self::stamp_silent_prekeys`] and of the wipe
    /// (a damaged retired list, a set another handle changed, the store's).
    pub(crate) fn settle_prekey_custody(
        &self,
        network: &NetworkId,
        reached: bool,
    ) -> Result<(), RefillError> {
        #[cfg(test)]
        SETTLED.with(|calls| {
            calls
                .borrow_mut()
                .push((network.as_bytes().to_vec(), reached));
        });
        let stamped = if reached {
            self.stamp_silent_prekeys(network.as_bytes())
        } else {
            Ok(())
        };
        let wiped = wipe_retired_prekeys(
            &self.database,
            (
                &self.root_key,
                self.device().registration_id(),
                self.device_id(),
            ),
            &*self.wall_clock,
        )
        .map_err(RefillError::from);
        stamped.and(wiped)
    }

    /// Stamps the keys of every node of `network` silent for 30 days at the time
    /// of the profile's wall clock. A clock that gives no time, one earlier than
    /// the last answer and a node whose last answer is unknown stamp nothing.
    ///
    /// # Errors
    /// The damaged-record errors, a held set another handle kept changing, and
    /// the store's.
    pub(super) fn stamp_silent_prekeys(&self, network: &[u8]) -> Result<(), RefillError> {
        let now = self.custody_time();
        match State::read(self) {
            Err(RefillError::NoHeldPrekeys) => return Ok(()),
            Err(error) => return Err(error),
            Ok(state) if state.ledger().silent_ids(now, network).is_empty() => return Ok(()),
            Ok(_) => {}
        }
        self.settle(|state| state.stamp_silent(now, network))
    }
}

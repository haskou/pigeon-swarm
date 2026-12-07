// SPDX-License-Identifier: AGPL-3.0-only
//! The silent node: after an open's refill, a node of the opened network that
//! gave no answer for 30 days has all its keys stamped with the time of this
//! step, so the wipe of the retired list takes them 30 days later (ADR 0014
//! section 2.6.1). Run after the refill of the intro node, never when the
//! profile opens: the refill's answer refreshes the time of the last answer.
//! Only a step that sent a batch stamps, and only the nodes of its own network;
//! the others keep their keys held until spent (at most the cap).

use pigeon_proto::identity_records::NetworkId;

use super::{RefillError, state::State};
use crate::profile::Profile;
use crate::profile::pending_publication::retired::{WipedDevice, wipe_due};

impl Profile {
    /// The step after the open's reads and the refill of the intro node: stamps
    /// the keys of the nodes of `network` silent for 30 days if `reached` (a
    /// batch was sent), then wipes the retired keys past their 30 days, also
    /// when the stamp fails. Never run at open: the answer of the refill must
    /// come first. Errors: the first of those of the stamp and of the wipe.
    pub(crate) fn settle_prekey_custody(
        &self,
        network: &NetworkId,
        reached: bool,
    ) -> Result<(), RefillError> {
        let stamped = if reached {
            self.stamp_silent_prekeys(network.as_bytes())
        } else {
            Ok(())
        };
        let wiped = wipe_due(
            &self.database,
            &WipedDevice {
                vault: &self.vault,
                registration_id: self.signer().registration_id(),
                device_id: self.crypto_device_id(),
            },
            &*self.wall_clock,
        )
        .map_err(RefillError::from);
        stamped.and(wiped)
    }

    /// Stamps the keys of every node of `network` silent for 30 days at the
    /// time of the wall clock; a clock that gives no time or one earlier than
    /// the last answer, and a node whose last answer is unknown, stamp nothing.
    /// Errors: damaged records, a held set another handle kept changing, the
    /// store's.
    pub(super) fn stamp_silent_prekeys(&self, network: &[u8]) -> Result<(), RefillError> {
        let now = self.stamp_seconds();
        match State::read(self) {
            Err(RefillError::NoHeldPrekeys) => return Ok(()),
            Err(error) => return Err(error),
            Ok(state) if state.ledger().silent_ids(now, network).is_empty() => return Ok(()),
            Ok(_) => {}
        }
        self.settle(|state| state.stamp_silent(now, network))
    }
}

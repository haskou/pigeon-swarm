// SPDX-License-Identifier: AGPL-3.0-only
//! The rotation of the own static prekey pair (spec 3.2.1 rows P1 to P4,
//! "Transitions of the own static prekey pair"; ADR 0014 section 2.6.1).
//!
//! One step a day of each receiver, after its reads, or
//! before them when no round ended for one hour, and before the one-time refill, on
//! the class N directory connection of the intro node: for a device that is not
//! removed and whose publication is `Published`, rotate a pair that is due (P1)
//! and send the kept bundle of the last rotation while its retired pair is held
//! (P2), stamping the pair at the first confirmation (P3) or at the silent
//! bound (P4). The wipe of a retired pair (P5) needs no node and comes before
//! the step of its round (`super::wipe`), so the step may rotate again. A time
//! that was later than the clock for 30 days counts as due in P1 and P4
//! (`clock_ahead`).
//!
//! The rotation, its signature at the next bundle version and the writes of the
//! sealed set, the record `prekeys.rotation.v1` and the raised signed counter
//! happen in one synchronous function (`rotate`) and one transaction before any
//! request leaves; the seed is opened there only, and only when the rotation is
//! due. A held pair is checked against the record without the seed (`kept`).

use pigeon_core::registration::{resign::FIRST_SIGNED, rotation_record::RotationRecord};
use pigeon_platform::error_chain::chain_text;
use pigeon_store::private_prekeys::HeldPrekeys;

use crate::{
    directory::DirectoryClient,
    error::TransportError,
    port::DirectoryNode,
    profile::{
        Profile, UseOfNetwork,
        pending_publication::{PublicationState, signed_floor::StoredFloor},
    },
};

mod clock_ahead;
mod confirm;
mod error;
mod kept;
mod on_its_way;
mod rotate;

use error::RotationError;
pub(in crate::profile) use on_its_way::BundleOnItsWay;

/// The name of the record `prekeys.rotation.v1` in the database.
const RECORD_NAME: &str = "prekeys.rotation.v1";

impl Profile {
    /// Runs one static prekey step on `directory`, the class N connection of
    /// the receiver's intro node (rows P1 and P2 to P4, in the module
    /// documentation), while the use `used` lasts: after it nothing is rotated
    /// either. Errors: [`RotationError`] for a damaged or missing record, a
    /// seed that does not open when due, a removed device, a use that is over
    /// or the store; [`Profile::keep_prekeys`] logs it. Returns how the request
    /// failed, if it did.
    pub(super) async fn keep_static_prekeys<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        used: &UseOfNetwork,
    ) -> Result<Option<TransportError>, RotationError> {
        let permit = self.permit_in(used)?;
        let Some(kept) = self.settle_static_pair()? else {
            return Ok(None);
        };
        self.note_bundle_sent(&kept);
        let answer = directory
            .publish_bundle(kept.bundle().clone(), permit)
            .await;
        let _ = self.take_bundle_sent();
        let failed = answer.as_ref().err().cloned();
        self.settle_after_send(&kept, answer)?;
        Ok(failed)
    }

    /// Settles a step whose bundle is on its way and that nobody goes on with as one that timed
    /// out, so a node that takes the bundle and never answers does not escape the silent bound. A
    /// window that ends does not call for it: the next call goes on with the bundle. Nothing when
    /// no bundle is on its way. Synchronous, and an error is only logged, without a key.
    pub(crate) fn settle_cut_step(&self) {
        let Some(kept) = self.take_bundle_sent() else {
            return;
        };
        if let Err(error) = self.settle_after_send(&kept, Err(TransportError::TimedOut)) {
            tracing::warn!(error = %chain_text(&error), "a static prekey step that was cut was not settled");
        }
    }

    /// Row P1, then the record of row P2: rotates a pair that is due, and
    /// returns the record to send while a retired pair is held, or `None` when
    /// there is nothing to send. A rotation ends the mark of `clock_ahead` that
    /// allowed it, so a clock that steps back does not find the new times old.
    fn settle_static_pair(&self) -> Result<Option<RotationRecord>, RotationError> {
        if !matches!(self.publication_state()?, PublicationState::Published) {
            return Ok(None);
        }
        let clock = &*self.wall_clock;
        let Some(held) = self.held_static_pair()? else {
            return Ok(None);
        };
        let floor = StoredFloor::read(self, FIRST_SIGNED)?;
        let ahead_has_lasted = self.ahead_has_lasted()?;
        let made_ahead = ahead_has_lasted
            && held.prekeys.retired_prekey_ids().is_none()
            && held.prekeys.current_pair_is_later_than(clock);
        if made_ahead || held.prekeys.static_rotation_due(clock) {
            let kept = self.rotate_and_keep(held, &floor)?;
            if ahead_has_lasted {
                self.forget_ahead_mark()?;
            }
            return Ok(kept);
        }
        if held.prekeys.retired_prekey_ids().is_none() {
            return Ok(None);
        }
        self.kept_record(&held.prekeys, &floor).map(Some)
    }

    /// The sealed set as it stands, with the bytes it was read from.
    fn held_static_pair(&self) -> Result<Option<HeldPrekeys>, RotationError> {
        Ok(self.vault.sealed_prekeys(
            &self.database,
            self.signer().registration_id(),
            self.crypto_device_id(),
        )?)
    }
}

/// Runs between reading the records and the one transaction that writes them,
/// so a test can make another handle write in that gap. Nothing in a release
/// build.
#[cfg(test)]
fn between_read_and_write() {
    tests::run_between_read_and_write_hook();
}

/// Nothing happens between the read and the write outside tests.
#[cfg(not(test))]
const fn between_read_and_write() {}

#[cfg(test)]
pub(super) mod tests;

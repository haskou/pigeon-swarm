// SPDX-License-Identifier: AGPL-3.0-only
//! The rotation of the own static prekey pair at app open (spec 3.2.1 rows P1
//! to P5, "Transitions of the own static prekey pair"; ADR 0014 section 2.6.1).
//!
//! One step per receiver, after its reads and before the one-time refill, on
//! the class N directory connection of the intro node: drop a retired pair whose
//! grace is over (P5, with no gate), then, for a device that is not removed and
//! whose publication is `Published`, rotate a pair that is due (P1) and send the
//! kept bundle of the last rotation while its retired pair is held (P2),
//! stamping the pair at the first confirmation (P3) or at the silent bound (P4).
//!
//! The rotation, its signature at the next bundle version and the writes of the
//! sealed set, the record `prekeys.rotation.v1` and the raised signed counter
//! happen in one synchronous function (`rotate`) and one transaction before any
//! request leaves; the seed is opened there only, and only when the rotation is
//! due. A held pair is checked against the record without the seed (`kept`).

use pigeon_core::registration::{resign::FIRST_SIGNED, rotation_record::RotationRecord};
use pigeon_store::private_prekeys::{self, HeldPrekeys};

use super::{PublicationState, signed_floor::StoredFloor};
use crate::{directory::DirectoryClient, port::DirectoryNode, profile::Profile};

mod confirm;
mod error;
mod kept;
mod rotate;

pub(crate) use error::RotationError;

/// The name of the record `prekeys.rotation.v1` in the database.
pub(crate) const RECORD_NAME: &str = "prekeys.rotation.v1";

impl Profile {
    /// Runs the static prekey step of this open on `directory`, the class N
    /// connection of the intro node of the receiver's network (the module
    /// documentation gives the order of rows P5, P1 and P2 to P4).
    ///
    /// # Errors
    /// [`RotationError`] for a damaged or missing record, a seed that does not
    /// open when the rotation is due, a removed device and the store failures;
    /// the receiver logs it and goes on. An answer of the node that does not
    /// confirm the kept bundle is logged here and is no error.
    pub(crate) async fn keep_static_prekeys<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
    ) -> Result<(), RotationError> {
        self.drop_expired_retired_pair()?;
        let permit = self.refuse_sending_when_removed()?;
        let Some(kept) = self.settle_static_pair()? else {
            return Ok(());
        };
        let answer = directory
            .publish_bundle(kept.bundle().clone(), permit)
            .await;
        self.settle_after_send(&kept, answer)
    }

    /// Row P5: wipes a retired pair whose grace is over, with its seen base keys.
    /// It has no gate: a removed device or a profile that is not `Published` keeps
    /// no old pair past its window (spec 3.2.1 row P5).
    fn drop_expired_retired_pair(&self) -> Result<(), RotationError> {
        private_prekeys::drop_retired(
            &self.database,
            &self.root_key,
            self.device().registration_id(),
            self.device_id(),
            &*self.wall_clock,
        )?;
        Ok(())
    }

    /// Row P1, then the record of row P2: rotates a pair that is due, and
    /// returns the record to send while a retired pair is held, or `None` when
    /// there is nothing to send.
    fn settle_static_pair(&self) -> Result<Option<RotationRecord>, RotationError> {
        if !matches!(self.publication_state()?, PublicationState::Published) {
            return Ok(None);
        }
        let clock = &*self.wall_clock;
        let Some(held) = self.held_static_pair()? else {
            return Ok(None);
        };
        let floor = StoredFloor::read(self, FIRST_SIGNED)?;
        if held.prekeys.static_rotation_due(clock) {
            return self.rotate_and_keep(held, &floor);
        }
        if held.prekeys.retired_prekey_ids().is_none() {
            return Ok(None);
        }
        self.kept_record(&held.prekeys, &floor).map(Some)
    }

    /// The sealed set as it stands, with the bytes it was read from.
    fn held_static_pair(&self) -> Result<Option<HeldPrekeys>, RotationError> {
        Ok(private_prekeys::load_with_seal(
            &self.database,
            &self.root_key,
            self.device().registration_id(),
            self.device_id(),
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
mod tests;

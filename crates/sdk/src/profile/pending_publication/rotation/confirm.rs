// SPDX-License-Identifier: AGPL-3.0-only
//! Rows P3 and P4: what the answer to the kept bundle does to the retired pair.
//!
//! Only a `PublishBundle` answer of the kept bundle's version is a confirmation,
//! and the first one stamps the retired pair with the time of the answer (P3).
//! A step that sent the kept bytes at or after the rotation plus the grace and
//! got no confirmation stamps with its own time, so a pair that no node ever
//! confirms is still wiped (P4; ADR 0014 section 2.6.1). Every other answer
//! changes nothing, and nothing is signed again.

use pigeon_core::{registration::rotation_record::RotationRecord, rotation::silent_bound_reached};
use pigeon_platform::error_chain::chain_text;
use pigeon_store::private_prekeys;

use super::RotationError;
use crate::{
    error::TransportError,
    profile::{
        Profile, ProfileError, pending_publication::exits::publication_changed,
        wall_clock::unix_seconds,
    },
};

impl Profile {
    /// Applies the node's `answer` to the bundle of `record` that was just sent:
    /// stamps the retired pair for a confirmation (P3) or at the silent bound
    /// (P4). An answer that does not confirm is logged without a key and is not
    /// an error of the step: both pairs, the record and the counter stay.
    ///
    /// # Errors
    /// The errors of writing the stamp.
    pub(super) fn settle_after_send(
        &self,
        record: &RotationRecord,
        answer: Result<u64, TransportError>,
    ) -> Result<(), RotationError> {
        let confirmed = matches!(answer, Ok(version) if version == record.bundle().version);
        let at_bound = unix_seconds(&*self.wall_clock)
            .is_ok_and(|now| silent_bound_reached(record.rotated_at(), now));
        if confirmed || at_bound {
            self.stamp_retired_pair()?;
        }
        match answer {
            Ok(_) if confirmed => {}
            Ok(_) => tracing::warn!("the node answered the kept bundle with another version"),
            Err(error) => {
                tracing::warn!(error = %chain_text(&error), "the kept bundle was not confirmed");
            }
        }
        Ok(())
    }

    /// Stamps the retired pair with the wall clock, once: a pair that is stamped
    /// already, or no pair, writes nothing.
    fn stamp_retired_pair(&self) -> Result<(), RotationError> {
        let Some(held) = self.held_static_pair()? else {
            return Ok(());
        };
        let mut prekeys = held.prekeys;
        if !prekeys
            .stamp_retired(&*self.wall_clock)
            .map_err(ProfileError::from)?
        {
            return Ok(());
        }
        private_prekeys::replace(
            &self.database,
            &self.root_key,
            self.device().registration_id(),
            self.device_id(),
            &held.sealed,
            &prekeys,
        )
        .map_err(|error| RotationError::Profile(publication_changed(error)))
    }
}

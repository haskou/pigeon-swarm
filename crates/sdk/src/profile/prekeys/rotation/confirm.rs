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

use super::RotationError;
use crate::{
    error::TransportError,
    profile::{
        Profile, ProfileError, pending_publication::exits::publication_changed,
        wall_clock::unix_seconds,
    },
};

impl Profile {
    /// Applies the node's `answer` to the bundle of `record` just sent: stamps
    /// the retired pair for a confirmation (P3) or at the silent bound (P4). An
    /// answer that does not confirm is logged without a key and is no error;
    /// both pairs, the record and the counter stay. Errors: those of writing
    /// the stamp.
    pub(super) fn settle_after_send(
        &self,
        record: &RotationRecord,
        answer: Result<u64, TransportError>,
    ) -> Result<(), RotationError> {
        let confirmed = matches!(answer, Ok(version) if version == record.bundle().version);
        let at_bound = may_have_left(&answer)
            && unix_seconds(&*self.wall_clock)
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
    pub(in crate::profile::prekeys) fn stamp_retired_pair(&self) -> Result<(), RotationError> {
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
        self.vault
            .replace_prekeys(
                &self.database,
                self.signer().registration_id(),
                self.crypto_device_id(),
                &held.sealed,
                &prekeys,
            )
            .map_err(|error| RotationError::Profile(publication_changed(error)))
    }
}

/// Whether the request that ended with `answer` may have left the device: a connection that could
/// not be opened, or a request that could not be made, sent nothing. A dial that got no answer
/// ends with the timeout of a request, and counts as one.
const fn may_have_left(answer: &Result<u64, TransportError>) -> bool {
    match answer {
        Err(
            TransportError::InvalidAddress
            | TransportError::Build(_)
            | TransportError::Connect(_)
            | TransportError::Proof(_),
        ) => false,
        Ok(_)
        | Err(
            TransportError::Request(_)
            | TransportError::TimedOut
            | TransportError::Rejected(_)
            | TransportError::TimestampRefused { .. }
            | TransportError::UnexpectedResponse
            | TransportError::DirectoryRefused { .. },
        ) => true,
    }
}

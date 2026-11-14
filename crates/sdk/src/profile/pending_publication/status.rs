// SPDX-License-Identifier: AGPL-3.0-only
//! What the user sees of the publication of the device's keys (spec section 1,
//! decision row "Re-sign window and publication exits": "the user sees the
//! state"): where a publication in progress is signed for, when another node
//! may take it over, and when the private keys of a replaced batch are wiped.
//! Public data only: addresses and times, never a key, an id or a signed message.

use super::{PublicationState, first_refusal, retired::StoredRetired};
use crate::profile::{Profile, ProfileError};

/// Where the publication of this device's bundle and one-time prekeys stands.
/// Public data only. New fields may be added.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PublicationStatus {
    /// The address of the node a publication in progress is signed for, or
    /// `None` when none is in progress.
    pub pending_at: Option<String>,
    /// The Unix seconds at which another node first refused that publication,
    /// or `None` when none did.
    pub first_refusal_at: Option<u64>,
    /// From this Unix second on, a publication at another node signs a fresh
    /// batch for that node: 24 hours after the first refusal. `None` when no
    /// other node refused yet.
    pub may_move_after: Option<u64>,
    /// The first Unix second at which the private one-time keys of a batch that
    /// a move or a re-sign replaced are wiped (at the first open at or after it),
    /// or `None` when no such key waits for its 30 days.
    pub next_wipe_at: Option<u64>,
    /// How many private one-time keys of replaced batches the profile still
    /// holds, the ones whose 30 days have not started yet (the new batch is not
    /// published) included.
    pub retired_keys: usize,
}

impl Profile {
    /// Where the publication of this device's keys stands (see
    /// [`PublicationStatus`]). Reads the profile only; sends nothing.
    ///
    /// # Errors
    /// [`ProfileError::PendingPublicationMalformed`],
    /// [`ProfileError::FirstRefusalMalformed`] and
    /// [`ProfileError::RetiredPrekeysMalformed`] for a damaged record (never read
    /// as "no record"); [`ProfileError::Store`] when a record cannot be read.
    pub fn publication_status(&self) -> Result<PublicationStatus, ProfileError> {
        let pending_at = match self.publication_state()? {
            PublicationState::Interrupted(pending) => Some(pending.node_address().to_owned()),
            PublicationState::Fresh | PublicationState::Published => None,
        };
        let first_refusal = first_refusal::read(self)?;
        let retired = StoredRetired::read(&self.database)?.list;
        Ok(PublicationStatus {
            pending_at,
            first_refusal_at: first_refusal.map(|refusal| refusal.at),
            may_move_after: first_refusal.map(first_refusal::FirstRefusal::may_move_after),
            next_wipe_at: retired.next_wipe_at(),
            retired_keys: retired.entries().len(),
        })
    }
}

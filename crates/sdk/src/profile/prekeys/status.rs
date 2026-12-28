// SPDX-License-Identifier: AGPL-3.0-only
//! Doc-dense by design: a public status type documents each field.
//!
//! What the user sees of the publication of the device's keys (ADR 0014 section
//! 8, "Re-sign window and publication exits: values"): where a publication in
//! progress is signed for, when another node may take it over, and when the
//! private keys of a replaced batch are wiped. Public data only: addresses and
//! times.

use crate::profile::{
    Profile, ProfileError,
    pending_publication::{PublicationState, first_refusal, retired::StoredRetired},
};

/// Where the publication of this device's bundle and one-time prekeys stands.
/// Public data only. New fields may be added.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PublicationStatus {
    /// The node a publication in progress is signed for, if any.
    pub pending_at: Option<String>,
    /// When another node first refused that publication (Unix seconds).
    pub first_refusal_at: Option<u64>,
    /// From this Unix second a publication at another node signs a fresh batch
    /// for it: 24 hours after the first refusal.
    pub may_move_after: Option<u64>,
    /// From when the private one-time keys of a replaced batch are next wiped:
    /// after it once every inbox was read to the end, or about 30 days later
    /// whatever was read; `None` when none waits for its 30 days.
    pub next_wipe_at: Option<u64>,
    /// How many private one-time keys of replaced batches the profile still
    /// holds, those whose 30 days have not started included.
    pub retired_keys: usize,
}

impl Profile {
    /// Where the publication of this device's keys stands. Reads the profile
    /// only; sends nothing.
    ///
    /// # Errors
    /// `StoredRecordMalformed` for a damaged record (never read as "no record"),
    /// [`ProfileError::Store`].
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

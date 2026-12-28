// SPDX-License-Identifier: AGPL-3.0-only
//! Where the first publication of a profile stands, read from the profile at every open (ADR
//! 0014 section 2.9.1). The three values are the whole table: a profile that this device
//! created either never kept its first records, keeps them and no node confirmed them, or had
//! them confirmed.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_store::own_records;

use super::{PendingPublication, PublicationState};
use crate::profile::{Profile, ProfileError};

/// The state of the first publication of a profile.
///
/// A front end reads it through [`OpenedAccount::open_in`](crate::OpenedAccount::open_in), which
/// answers a type that starts a session only for [`Confirmed`](Self::Confirmed); the older opens
/// of [`Profile`] do not gate the mailboxes, the linking or the session, and a message received
/// or a device linked while the records are unconfirmed ends the resend.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the three states of one table: a front end lists every one and takes no wildcard"
)]
pub enum FirstPublication {
    /// This device created the account and holds no own records: the witness of the creation
    /// went with the process, so these records can never be signed. Nothing may be sent, and, as
    /// far as this profile knows, no node holds this account.
    NotSigned,
    /// The first records are signed and kept and no node confirmed them. They can be sent
    /// again, unchanged, to the node `node_address` names (`resend_first_publication`).
    Unconfirmed {
        /// The address the kept publication was last sent to.
        node_address: String,
    },
    /// A node took the first records and served them back, or another way made the profile:
    /// a recovery or a linking is not this read's business.
    Confirmed,
}

/// What the profile holds, with the kept publication itself for the one that sends it.
enum Reading {
    NotSigned,
    Unconfirmed(Box<PendingPublication>),
    Confirmed,
}

impl Profile {
    /// Where the first publication of this profile stands. The profile is the creator's
    /// when no recovery made it and no linking activated it; any other profile is
    /// [`FirstPublication::Confirmed`].
    ///
    /// # Errors
    /// [`ProfileError::StoredRecordMalformed`] for a damaged record (never read as
    /// `Confirmed` or `NotSigned`), [`ProfileError::Store`].
    pub fn first_publication(&self) -> Result<FirstPublication, ProfileError> {
        Ok(match self.read_first_publication()? {
            Reading::NotSigned => FirstPublication::NotSigned,
            Reading::Unconfirmed(pending) => FirstPublication::Unconfirmed {
                node_address: pending.node_address().to_owned(),
            },
            Reading::Confirmed => FirstPublication::Confirmed,
        })
    }

    /// The kept first publication when the state is `Unconfirmed`, else `None`: the
    /// one read of the state, shared by [`Profile::first_publication`] and the resend.
    pub(crate) fn unconfirmed_first_publication(
        &self,
    ) -> Result<Option<PendingPublication>, ProfileError> {
        Ok(match self.read_first_publication()? {
            Reading::Unconfirmed(pending) => Some(*pending),
            Reading::NotSigned | Reading::Confirmed => None,
        })
    }

    /// The one decision of the table: origin first (a recovery or a linking is `Confirmed`),
    /// then the kept record, then the own records.
    fn read_first_publication(&self) -> Result<Reading, ProfileError> {
        if self.made_by_recovery()? || self.listing_seen_at_activation()?.is_some() {
            return Ok(Reading::Confirmed);
        }
        Ok(match self.publication_state()? {
            PublicationState::Interrupted(pending) => Reading::Unconfirmed(pending),
            PublicationState::Fresh | PublicationState::Published => {
                if own_records::load(&self.database)?.is_none() {
                    Reading::NotSigned
                } else {
                    Reading::Confirmed
                }
            }
        })
    }
}

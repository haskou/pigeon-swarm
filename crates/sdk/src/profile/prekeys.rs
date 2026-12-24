// SPDX-License-Identifier: AGPL-3.0-only
//! The upkeep of this device's static prekey pair and the keys it holds, after
//! the first publication: the rotation of the pair (`rotation`, spec 3.2.1 rows
//! P1 to P4), the wipe of the retired keys (`wipe`, row P5), the keys held and
//! their ids (`held_prekeys`) and the status the user reads (`status`).
//!
//! Three entries. The receiver calls [`Profile::keep_prekeys`] once a day, from its
//! first round that hands out nothing on, on its directory connection: the static
//! step, then the refill of the one-time pool. The two wipes need no node:
//! [`Profile::wipe_read_to_end`] of the receiver, and [`Profile::check_late_wipe`]
//! of the start of the messenger, of the opening of an inbox and of the receiver.
//! An error of any of them is logged and fails no caller. The first publication,
//! its exits, the refill, the custody ledger and the retired list are in
//! `pending_publication`, which this module imports and which never imports this
//! module (ADR 0028 section 2.5.8).
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_platform::error_chain::chain_text;
use pigeon_proto::identity_records::NetworkId;

use super::{Profile, pending_publication::Attempt};
use crate::{directory::DirectoryClient, port::DirectoryNode};

mod held_prekeys;
mod rotation;
mod status;
mod wipe;

pub(in crate::profile) use held_prekeys::mark_held_ids_used;
#[cfg(test)]
pub(crate) use rotation::tests::planted;
pub use status::PublicationStatus;

impl Profile {
    /// Keeps the prekeys of this device at one node of `network` for one day:
    /// the static step, then the refill of the one-time pool; says whether the
    /// refill handed a batch to the node. A failed step is logged without a key
    /// and does not stop the next.
    pub(in crate::profile) async fn keep_prekeys<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        network: &NetworkId,
    ) -> Attempt {
        if let Err(error) = self.keep_static_prekeys(directory).await {
            tracing::warn!(error = %chain_text(&error), "the static prekeys were not kept");
        }
        let attempt = self.refill_one_time_prekeys(network, directory).await;
        if let Err(error) = &attempt.result {
            tracing::warn!(error = %chain_text(error), "the one-time prekeys were not refilled");
        }
        attempt
    }
}

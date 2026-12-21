// SPDX-License-Identifier: AGPL-3.0-only
//! Reading the account's `DeviceList` from the directory nodes for the wait:
//! every node of the rotation once, bounded in time (ADR 0025 sections 2.8.5
//! and 9.10).
//!
//! The wait decides on all the answers at once: `pigeon_core::held_record::judge`
//! calls the decision of `pigeon-crypto` that reads them like rule R3 of the
//! reply does (`ProvisioningPort::decide_reply`). Nothing here judges a list.

use std::time::Duration;

use pigeon_crypto::identity_records::fetched::FetchedAnswers;

use crate::{reply::DeviceListSource, rotation::NodeRotation};

/// Asks every node of `rotation` once for the list and returns all the
/// answers. `None` when the answers cannot be made into one set. The
/// rotation ends early when `stop` says so.
pub(super) async fn fetch_rotation<P, L>(
    source: &L,
    rotation: &NodeRotation,
    provisioning: &P,
    limit: Duration,
    stop: &(dyn Fn() -> bool + Sync),
) -> Option<FetchedAnswers>
where
    L: DeviceListSource<P>,
{
    match source
        .fetch_every_answer(provisioning, rotation.addresses(), limit, stop)
        .await
    {
        Ok(answers) => Some(answers),
        Err(error) => {
            tracing::debug!(
                error = &error as &dyn std::error::Error,
                "the directory nodes did not serve the device list"
            );
            None
        }
    }
}

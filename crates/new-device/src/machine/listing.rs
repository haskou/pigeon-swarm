// SPDX-License-Identifier: AGPL-3.0-only
//! Reading the account's `DeviceList` from the directory nodes: the fetch (one
//! node at a time, bounded in time) and R3, the fresh list the reply needs
//! (ADR 0011 section 2.6; ADR 0025 section 2.8.4, "The reply").
//!
//! The verdict on what a node served is the pure function
//! `pigeon_core::held_record::judge`, which the wait calls. The token of a
//! fresh list is made by the port ([`ProvisioningPort::fresh_list_of_served`]),
//! the one place that makes it.

use std::time::Duration;

use crate::{
    error::LinkingError, provisioning::ProvisioningPort, reply::DeviceListSource,
    rotation::NodeRotation, timers::LISTING_FETCH_INTERVAL,
};

/// Fetches the list from the first node of the rotation that answers, and
/// moves the rotation past it. `None` when no node answered.
pub(super) async fn fetch_from_rotation<P, L>(
    source: &L,
    rotation: &mut NodeRotation,
    provisioning: &P,
    limit: Duration,
) -> Option<Vec<u8>>
where
    L: DeviceListSource<P>,
{
    for index in rotation.cycle() {
        let address = rotation.address(index)?.to_owned();
        match source
            .fetch_device_list(provisioning, &address, limit)
            .await
        {
            Ok(bytes) => {
                rotation.answered_by(index);
                return Some(bytes);
            }
            Err(error) => {
                tracing::debug!(
                    error = &error as &dyn std::error::Error,
                    "a directory node did not serve the device list"
                );
            }
        }
    }
    None
}

/// R3: the newest `DeviceList` of the account that verifies under its keys and
/// is not older than the one the provisioning carried, from the first node of
/// the rotation that serves one, as the token that the reply of kind
/// "confirmed" needs, with the bytes it was made from. A node that serves a list
/// that does not verify is skipped like one that does not answer.
///
/// # Errors
///
/// [`LinkingError::DeviceListUnavailable`] when no node served a usable list.
pub async fn fetch_verified<P, X, Dr, L>(
    source: &L,
    port: &X,
    rotation: &mut NodeRotation,
    provisioning: &P,
) -> Result<(X::Fresh, Vec<u8>), LinkingError>
where
    Dr: ?Sized,
    X: ProvisioningPort<P, Dr>,
    L: DeviceListSource<P>,
{
    for index in rotation.cycle() {
        let Some(address) = rotation.address(index).map(str::to_owned) else {
            break;
        };
        let Ok(bytes) = source
            .fetch_device_list(provisioning, &address, LISTING_FETCH_INTERVAL)
            .await
        else {
            continue;
        };
        if let Ok(list) = port.fresh_list_of_served(provisioning, &bytes) {
            rotation.answered_by(index);
            return Ok((list, bytes));
        }
    }
    Err(LinkingError::DeviceListUnavailable)
}

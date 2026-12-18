// SPDX-License-Identifier: AGPL-3.0-only
//! The fetch of a device list for rule R3 (ADR 0011 section 2.6.5): the only
//! crate that makes a `FetchedDeviceList` or a `FetchedAnswers`. The session
//! send asks one node ([`fetch_for_r3`]); the linking reply asks every node of
//! its rotation ([`fetch_every_answer`], ADR 0025 section 9.7).
//!
//! The transport stays in the caller: [`DeviceListSource`] is the port the SDK
//! implements over its directory connection (which keeps the ADR 0027 section
//! 2.2 rule that an own list never reaches a contact's verifier). This crate
//! holds the `DirectoryCharter` that [`fetch_for_r3`] spends; no other code can
//! name it (ADR 0004 section 3), so every list that reaches the R3 decision was
//! returned by a fetch.

mod rotation;

use std::future::Future;

use pigeon_crypto::{
    account::AccountId, clock::MaybeSend, identity_records::fetched::FetchedDeviceList,
};
use pigeon_directory_charter::DirectoryCharter;

pub use self::rotation::{RotationSource, fetch_every_answer};

/// Where the R3 fetch asks for a list: the directory connection of the send.
pub trait DeviceListSource {
    /// Why a fetch failed (the transport's own error, never a list byte).
    type Error;

    /// The `DeviceList` bytes the node serves for `account_id`, not verified.
    fn fetch_device_list(
        &mut self,
        account_id: &AccountId,
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>> + MaybeSend;
}

/// The R3 fetch: asks `source` once for the `DeviceList` of `account_id` and
/// returns it as the input of the R3 decision. One request, nothing else is
/// fetched.
///
/// # Errors
///
/// The error of `source` when the request fails; nothing is returned then.
pub async fn fetch_for_r3<S: DeviceListSource>(
    source: &mut S,
    account_id: &AccountId,
) -> Result<FetchedDeviceList, S::Error> {
    let bytes = source.fetch_device_list(account_id).await?;
    Ok(FetchedDeviceList::from_node(
        account_id,
        bytes,
        &DirectoryCharter::mint(),
    ))
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: AGPL-3.0-only
//! The one fetch of the own `DeviceList` of a publication: the bytes are
//! observed before they are verified (ADR 0027 section 2.2), so a change
//! another device made raises its notice once and is never absorbed
//! silently. A profile with no anchor yet (an unconfirmed recovery) observes
//! nothing, which makes the same fetch right for every operation.

use pigeon_core::own_list::VerifiedOwnList;
use pigeon_proto::directory::ErrorCode;

use super::{OwnListError, OwnListSubject};
use crate::{
    directory::DirectoryClient, error::TransportError, port::DirectoryNode, profile::Profile,
};

/// Fetches the account's `DeviceList` as the node serves it now, observes the
/// bytes and verifies them under the account's keys.
///
/// # Errors
/// [`OwnListError::DeviceListMissing`] when the node holds no list for the
/// account; [`OwnListError::ServedInvalid`] for a list that does not verify;
/// [`OwnListError::Sdk`] for the transport and for a stored observation record
/// that does not decode.
pub(crate) async fn fetch_served<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
    subject: &OwnListSubject<'_>,
) -> Result<VerifiedOwnList, OwnListError> {
    let served = match directory
        .fetch_device_list(*subject.account_id.as_bytes())
        .await
    {
        Ok(served) => served,
        Err(
            error @ TransportError::DirectoryRefused {
                code: ErrorCode::NotFound | ErrorCode::UnknownAccount,
                ..
            },
        ) => return Err(OwnListError::DeviceListMissing(error)),
        Err(error) => return Err(error.into()),
    };
    let observed = served.observe_crypto(profile, subject.account_id, subject.keys)?;
    VerifiedOwnList::verify(observed.into_bytes(), subject.keys)
        .map_err(OwnListError::ServedInvalid)
}

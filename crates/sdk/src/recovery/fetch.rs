// SPDX-License-Identifier: AGPL-3.0-only
//! Reading the account's records from the node: a record the node does not
//! hold is an answer, not a failure (spec section 3.5).

use pigeon_proto::directory::ErrorCode;

use crate::{
    directory::{DirectoryClient, FetchKind, ServedDeviceList},
    error::TransportError,
    port::DirectoryNode,
};

/// The stored bytes of the record of `kind` of `account_id`, or `None` when the
/// node holds none (`NotFound`, or `UnknownAccount` for an account it never
/// saw). Every other refusal and every transport failure is an error.
pub(super) async fn fetch_if_held<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    kind: FetchKind,
    account_id: [u8; 32],
) -> Result<Option<Vec<u8>>, TransportError> {
    held(directory.fetch_record(kind, account_id).await)
}

/// The `DeviceList` of `account_id` as the node serves it, or `None` when the
/// node holds none, as [`fetch_if_held`]. Its bytes leave the served list only
/// by an exit that names whose list it is.
pub(super) async fn fetch_list_if_held<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    account_id: [u8; 32],
) -> Result<Option<ServedDeviceList>, TransportError> {
    held(directory.fetch_device_list(account_id).await)
}

/// `None` for the refusals that say the node holds no such record.
fn held<T>(fetched: Result<T, TransportError>) -> Result<Option<T>, TransportError> {
    match fetched {
        Ok(record) => Ok(Some(record)),
        Err(TransportError::DirectoryRefused {
            code: ErrorCode::NotFound | ErrorCode::UnknownAccount,
            ..
        }) => Ok(None),
        Err(error) => Err(error),
    }
}

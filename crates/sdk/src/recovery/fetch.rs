// SPDX-License-Identifier: AGPL-3.0-only
//! Reading the account's records from the node: a record the node does not
//! hold is an answer, not a failure (spec section 3.5).

use pigeon_net::directory::{ErrorCode, RecordKind};

use crate::{directory::DirectoryClient, error::TransportError, port::DirectoryNode};

/// The stored bytes of the record of `kind` of `account_id`, or `None` when the
/// node holds none (`NotFound`, or `UnknownAccount` for an account it never
/// saw). Every other refusal and every transport failure is an error.
pub(super) async fn fetch_if_held<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    kind: RecordKind,
    account_id: [u8; 32],
) -> Result<Option<Vec<u8>>, TransportError> {
    match directory.fetch_record(kind, account_id).await {
        Ok(record) => Ok(Some(record)),
        Err(TransportError::DirectoryRefused {
            code: ErrorCode::NotFound | ErrorCode::UnknownAccount,
            ..
        }) => Ok(None),
        Err(error) => Err(error),
    }
}

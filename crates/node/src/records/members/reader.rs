// SPDX-License-Identifier: AGPL-3.0-only
//! Who is a member, as the file says (ADR 0039 section 2.2): the one rule, which the
//! start, the new read after a commit and every request that is granted share.

use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, IdentityDoc, NetworkId, Signed};
use rusqlite::Connection;

use super::Device;
use crate::records::{
    RecordStoreError,
    device_list::active_devices_in,
    identity_doc::{admitted, stored_document},
};

/// The accounts that hold a place, in ascending order, at most `most` of them.
pub(in crate::records) fn accounts(
    connection: &Connection,
    most: usize,
) -> Result<Vec<[u8; ACCOUNT_ID_BYTES]>, RecordStoreError> {
    let most = i64::try_from(most).unwrap_or(i64::MAX);
    let mut statement = connection
        .prepare("SELECT account_id FROM admitted_identities ORDER BY account_id LIMIT ?1")?;
    let accounts = statement.query_map([most], |row| row.get(0))?;
    Ok(accounts.collect::<Result<_, _>>()?)
}

/// Whether the stored `IdentityDoc` of `account_id` lists `network`.
pub(in crate::records) fn lists_network(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    network: &NetworkId,
) -> Result<bool, RecordStoreError> {
    let Some(stored) = stored_document(connection, account_id)? else {
        return Ok(false);
    };
    let document = Signed::<IdentityDoc>::decode(&stored.record)
        .map_err(|_| RecordStoreError::CorruptRecord)?;
    Ok(document.fields.network_ids.contains(network))
}

/// The active devices of `account_id`, the lowest id first, when it is a member of
/// `network`: it holds a place, and its stored `IdentityDoc` lists the network. The
/// document that an account has in the public network counts for nothing here.
pub(super) fn active_devices(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    network: &NetworkId,
) -> Result<Vec<Device>, RecordStoreError> {
    if !admitted::is_counted(connection, account_id)?
        || !lists_network(connection, account_id, network)?
    {
        return Ok(Vec::new());
    }
    let active = active_devices_in(connection, account_id)?;
    Ok(active
        .iter()
        .map(|(id, key)| Device {
            id: id.get(),
            key: key.serialize(),
        })
        .collect())
}

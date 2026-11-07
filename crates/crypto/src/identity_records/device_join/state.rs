// SPDX-License-Identifier: AGPL-3.0-only
//! The bytes of a join's persistent state, in the layout and with the checks of
//! the documentation of `device_join`.

use pigeon_proto::identity_records::{
    ACCOUNT_ID_BYTES, DEVICE_AUTH_PUBLIC_KEY_BYTES, DeviceEntry, DeviceState, MAX_DEVICE_ENTRIES,
};

use crate::account::AccountId;
use crate::error::RecordError;
use crate::identity_records::device_list::DeviceSet;

/// Format byte of the stored state.
const STATE_FORMAT: u8 = 0x01;
/// State byte of a listed key (the `DeviceList` layout's value, ADR 0011 section 2.2).
const STATE_LISTED: u8 = 0x01;
/// State byte of a revoked key.
const STATE_REVOKED: u8 = 0x02;
/// Bytes before the entries: format, account, version, count.
pub(super) const HEADER_BYTES: usize = 1 + ACCOUNT_ID_BYTES + 8 + 2;
/// Bytes of one entry: key, device id, state.
pub(super) const ENTRY_BYTES: usize = DEVICE_AUTH_PUBLIC_KEY_BYTES + 1 + 1;

const _: () = assert!(MAX_DEVICE_ENTRIES <= u16::MAX as usize);

/// The stored state of a join.
pub(super) fn encode(account_id: &AccountId, version: u64, devices: &DeviceSet) -> Vec<u8> {
    let entries = devices.entries();
    let mut bytes = Vec::with_capacity(HEADER_BYTES + entries.len() * ENTRY_BYTES);
    bytes.push(STATE_FORMAT);
    bytes.extend_from_slice(account_id.as_bytes());
    bytes.extend_from_slice(&version.to_be_bytes());
    let count = u16::try_from(entries.len()).unwrap_or(u16::MAX);
    bytes.extend_from_slice(&count.to_be_bytes());
    for entry in &entries {
        bytes.extend_from_slice(&entry.auth_public_key);
        bytes.push(entry.device_id);
        bytes.push(match entry.state {
            DeviceState::Listed => STATE_LISTED,
            DeviceState::Revoked => STATE_REVOKED,
        });
    }
    bytes
}

/// The version and devices of stored state of the account `account_id`.
pub(super) fn decode(
    bytes: &[u8],
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<(u64, DeviceSet), RecordError> {
    let (header, body) = bytes
        .split_at_checked(HEADER_BYTES)
        .ok_or(RecordError::InvalidJoinState)?;
    let (format, header) = header.split_at(1);
    let (stored_account, header) = header.split_at(ACCOUNT_ID_BYTES);
    let (version, count) = header.split_at(8);
    let count = usize::from(u16::from_be_bytes(
        count
            .try_into()
            .map_err(|_| RecordError::InvalidJoinState)?,
    ));
    if format != [STATE_FORMAT]
        || stored_account != account_id.as_slice()
        || count > MAX_DEVICE_ENTRIES
        || body.len() != count * ENTRY_BYTES
    {
        return Err(RecordError::InvalidJoinState);
    }
    let entries = body
        .as_chunks::<ENTRY_BYTES>()
        .0
        .iter()
        .map(entry_from_state)
        .collect::<Result<Vec<_>, _>>()?;
    let ascending = entries
        .windows(2)
        .all(|pair| pair[0].auth_public_key < pair[1].auth_public_key);
    if !ascending {
        return Err(RecordError::InvalidJoinState);
    }
    let devices = DeviceSet::from_entries(&entries).map_err(|_| RecordError::InvalidJoinState)?;
    let version = u64::from_be_bytes(
        version
            .try_into()
            .map_err(|_| RecordError::InvalidJoinState)?,
    );
    Ok((version, devices))
}

/// One stored entry; the key and the id are checked by `DeviceSet::from_entries`.
fn entry_from_state(chunk: &[u8; ENTRY_BYTES]) -> Result<DeviceEntry, RecordError> {
    let (key, rest) = chunk.split_at(DEVICE_AUTH_PUBLIC_KEY_BYTES);
    let (device_id, state) = match *rest {
        [device_id, STATE_LISTED] => (device_id, DeviceState::Listed),
        [device_id, STATE_REVOKED] => (device_id, DeviceState::Revoked),
        _ => return Err(RecordError::InvalidJoinState),
    };
    Ok(DeviceEntry {
        auth_public_key: key.try_into().map_err(|_| RecordError::InvalidJoinState)?,
        device_id,
        state,
    })
}

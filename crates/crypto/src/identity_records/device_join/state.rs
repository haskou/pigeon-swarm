// SPDX-License-Identifier: AGPL-3.0-only
//! The bytes of a join's persistent state, in the layout and with the checks of
//! the documentation of `device_join`.

use std::collections::BTreeMap;

use pigeon_proto::identity_records::{
    ACCOUNT_ID_BYTES, DEVICE_AUTH_PUBLIC_KEY_BYTES, DeviceEntry, DeviceState, MAX_DEVICE_ENTRIES,
};

use crate::account::AccountId;
use crate::error::RecordError;
use crate::identity_records::device_list::DeviceSet;
use crate::identity_records::device_list::checkpoint::Checkpoint;

/// Format byte of the stored state (spec §4.9.4: `0x02` carries the
/// checkpoint and the served view; any other byte is corruption).
const STATE_FORMAT: u8 = 0x02;
/// State byte of a listed key (the `DeviceList` layout's value, ADR 0011 section 2.2).
const STATE_LISTED: u8 = 0x01;
/// State byte of a tombstone of the served list.
const STATE_SERVED_TOMBSTONE: u8 = 0x02;
/// State byte of a key revoked by a lesson only: a stored value, never on
/// the wire.
const STATE_LESSON_REVOKED: u8 = 0x03;
/// Bytes before the entries: format, account, version, floor, compacted
/// count, served floor, served compacted count, entry count.
pub(super) const HEADER_BYTES: usize = 1 + ACCOUNT_ID_BYTES + 8 + 8 + 4 + 8 + 4 + 2;
/// Bytes of one entry: key, device id, state, `added_at`.
pub(super) const ENTRY_BYTES: usize = DEVICE_AUTH_PUBLIC_KEY_BYTES + 1 + 1 + 8;

const _: () = assert!(MAX_DEVICE_ENTRIES <= u16::MAX as usize);

/// The stored state of a join: `devices` (the join) and `served` (the served
/// view, tombstones only), one entry per key; a tombstone of the served list
/// is written once, under the join's entry where the join holds it.
pub(super) fn encode(
    account_id: &AccountId,
    version: u64,
    devices: &DeviceSet,
    served: &DeviceSet,
) -> Vec<u8> {
    let mut entries: BTreeMap<_, _> = devices
        .entries()
        .into_iter()
        .map(|entry| {
            let state = match entry.state {
                DeviceState::Listed => STATE_LISTED,
                DeviceState::Revoked => STATE_LESSON_REVOKED,
            };
            (entry.auth_public_key, (entry, state))
        })
        .collect();
    for tombstone in served.entries() {
        entries
            .entry(tombstone.auth_public_key)
            .and_modify(|(_, state)| *state = STATE_SERVED_TOMBSTONE)
            .or_insert((tombstone, STATE_SERVED_TOMBSTONE));
    }
    let mut bytes = Vec::with_capacity(HEADER_BYTES + entries.len() * ENTRY_BYTES);
    bytes.push(STATE_FORMAT);
    bytes.extend_from_slice(account_id.as_bytes());
    bytes.extend_from_slice(&version.to_be_bytes());
    bytes.extend_from_slice(&devices.floor().to_be_bytes());
    bytes.extend_from_slice(&devices.compacted_count().to_be_bytes());
    bytes.extend_from_slice(&served.floor().to_be_bytes());
    bytes.extend_from_slice(&served.compacted_count().to_be_bytes());
    let count = u16::try_from(entries.len()).unwrap_or(u16::MAX);
    bytes.extend_from_slice(&count.to_be_bytes());
    for (entry, state) in entries.values() {
        bytes.extend_from_slice(&entry.auth_public_key);
        bytes.push(entry.device_id);
        bytes.push(*state);
        bytes.extend_from_slice(&entry.added_at.to_be_bytes());
    }
    bytes
}

/// The version, the join and the served view of stored state of the account
/// `account_id`, with every read-back rule of the documentation of
/// `device_join`.
pub(super) fn decode(
    bytes: &[u8],
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<(u64, DeviceSet, DeviceSet), RecordError> {
    let (header, body) = bytes
        .split_at_checked(HEADER_BYTES)
        .ok_or(RecordError::InvalidJoinState)?;
    let (format, header) = header.split_at(1);
    let (stored_account, header) = header.split_at(ACCOUNT_ID_BYTES);
    let (version, header) = header.split_at(8);
    let (floor, header) = header.split_at(8);
    let (compacted_count, header) = header.split_at(4);
    let (served_floor, header) = header.split_at(8);
    let (served_compacted_count, count) = header.split_at(4);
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
    let version = be_u64(version)?;
    let checkpoint = Checkpoint::stored(be_u64(floor)?, be_u32(compacted_count)?)
        .ok_or(RecordError::InvalidJoinState)?;
    let served_checkpoint =
        Checkpoint::stored(be_u64(served_floor)?, be_u32(served_compacted_count)?)
            .filter(|served| served.within(checkpoint, version))
            .ok_or(RecordError::InvalidJoinState)?;
    let mut join_entries = Vec::with_capacity(count);
    let mut served_entries = Vec::new();
    let mut previous: Option<[u8; DEVICE_AUTH_PUBLIC_KEY_BYTES]> = None;
    for chunk in body.as_chunks::<ENTRY_BYTES>().0 {
        let (entry, state) = entry_from_state(chunk)?;
        if previous.is_some_and(|key| key >= entry.auth_public_key) {
            return Err(RecordError::InvalidJoinState);
        }
        previous = Some(entry.auth_public_key);
        // The rules of the served view (spec §4.9.4): a listed key and a
        // tombstone of the served list come from accepted lists, so at most
        // the version; a served tombstone is never below the served floor, a
        // lesson's never below the join's floor.
        let refused = match state {
            StoredState::Listed => entry.added_at > version,
            StoredState::ServedTombstone => {
                entry.added_at > version || served_checkpoint.covers(entry.added_at)
            }
            StoredState::LessonRevoked => checkpoint.covers(entry.added_at),
        };
        if refused {
            return Err(RecordError::InvalidJoinState);
        }
        if matches!(state, StoredState::ServedTombstone) {
            served_entries.push(entry);
        }
        // A served tombstone below the join's floor is in the served view
        // only: the join's floor revokes it, and the join stays canonical.
        if !matches!(state, StoredState::ServedTombstone) || !checkpoint.covers(entry.added_at) {
            join_entries.push(entry);
        }
    }
    let devices = DeviceSet::from_entries(&join_entries, checkpoint)
        .map_err(|_| RecordError::InvalidJoinState)?;
    let served = DeviceSet::from_entries(&served_entries, served_checkpoint)
        .map_err(|_| RecordError::InvalidJoinState)?;
    if !devices.is_canonical() || !served.is_canonical() {
        return Err(RecordError::InvalidJoinState);
    }
    Ok((version, devices, served))
}

/// A big-endian `u64` field of the stored state.
fn be_u64(field: &[u8]) -> Result<u64, RecordError> {
    Ok(u64::from_be_bytes(
        field
            .try_into()
            .map_err(|_| RecordError::InvalidJoinState)?,
    ))
}

/// A big-endian `u32` field of the stored state.
fn be_u32(field: &[u8]) -> Result<u32, RecordError> {
    Ok(u32::from_be_bytes(
        field
            .try_into()
            .map_err(|_| RecordError::InvalidJoinState)?,
    ))
}

/// What a stored entry is: the state byte of the layout.
#[derive(Clone, Copy)]
enum StoredState {
    /// `0x01`.
    Listed,
    /// `0x02`.
    ServedTombstone,
    /// `0x03`.
    LessonRevoked,
}

/// One stored entry and its state; the key and the id are checked by
/// `DeviceSet::from_entries`.
fn entry_from_state(chunk: &[u8; ENTRY_BYTES]) -> Result<(DeviceEntry, StoredState), RecordError> {
    let (key, rest) = chunk.split_at(DEVICE_AUTH_PUBLIC_KEY_BYTES);
    let (flags, added_at) = rest.split_at(2);
    let (device_id, stored) = match *flags {
        [device_id, STATE_LISTED] => (device_id, StoredState::Listed),
        [device_id, STATE_SERVED_TOMBSTONE] => (device_id, StoredState::ServedTombstone),
        [device_id, STATE_LESSON_REVOKED] => (device_id, StoredState::LessonRevoked),
        _ => return Err(RecordError::InvalidJoinState),
    };
    let state = match stored {
        StoredState::Listed => DeviceState::Listed,
        StoredState::ServedTombstone | StoredState::LessonRevoked => DeviceState::Revoked,
    };
    let entry = DeviceEntry {
        auth_public_key: key.try_into().map_err(|_| RecordError::InvalidJoinState)?,
        device_id,
        state,
        added_at: be_u64(added_at)?,
    };
    Ok((entry, stored))
}

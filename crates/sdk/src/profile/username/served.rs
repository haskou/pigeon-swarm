// SPDX-License-Identifier: AGPL-3.0-only
//! What a client does with the records a lookup or a search returned: every
//! record is checked through the whole refusal order of spec 3.6.4, a record
//! that fails any step is dropped, and of the records of one account the highest
//! `version` stays (an entry that comes with a higher version of the same account
//! and key is dropped, spec 3.6.5, "Replication of withdrawals"). A withdrawal is
//! kept: the old key still tells whose name it was. The one read that checks no
//! signature and no time is [`served_entry_of`], which only decides what a refused
//! step leaves at the node.

use pigeon_crypto::handle::index_key::{HandleIndexKey, IndexKind};
use pigeon_crypto::identity_records::handle_entry::{HandleEntryContext, VerifiedHandleEntry};
use pigeon_proto::directory::handle_limits::HANDLE_INDEX_KEY_BYTES;
use pigeon_proto::handle_entry::{HandleKind, SignedHandleEntry};
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, NetworkId};

use super::UsernameConfig;

/// The records of `served` that verify as records of `network` under `index_key`
/// of `kind` at the time `now`, one per account (the highest version).
#[must_use]
pub fn verify_served(
    served: &[Vec<u8>],
    network: &NetworkId,
    kind: IndexKind,
    index_key: [u8; HANDLE_INDEX_KEY_BYTES],
    config: &UsernameConfig,
    now: u64,
) -> Vec<VerifiedHandleEntry> {
    let rules = config.rules();
    let key = HandleIndexKey::received(kind, index_key);
    let context = HandleEntryContext {
        network_id: network,
        received_under: &key,
        now,
    };
    let mut kept: Vec<VerifiedHandleEntry> = Vec::new();
    for record in served {
        let Ok(entry) = VerifiedHandleEntry::verify(record, &rules, &context) else {
            continue;
        };
        match kept
            .iter_mut()
            .find(|held| held.account_id() == entry.account_id())
        {
            Some(held) if held.version() < entry.version() => *held = entry,
            Some(_) => {}
            None => kept.push(entry),
        }
    }
    kept
}

/// The entry of the own account that a node serves under a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ServedEntry {
    pub(super) version: u64,
    pub(super) published_at: u64,
}

/// The newest record of `account_id` for the index `read_under` among `served`, when it is an
/// entry; at an equal version the entry counts. A record signed for the other index does not count:
/// it is not under its own key. The records are decoded and not verified: a check by the clock of
/// this device would drop a live entry when that clock is wrong, and a withdrawal would end too
/// early. The node could as well serve nothing, so a false record gains it nothing.
pub(super) fn served_entry_of(
    served: &[Vec<u8>],
    read_under: IndexKind,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Option<ServedEntry> {
    served
        .iter()
        .filter_map(|record| SignedHandleEntry::decode(record).ok())
        .map(|signed| signed.fields)
        .filter(|fields| {
            fields.account_id == *account_id && IndexKind::from(fields.index) == read_under
        })
        .map(|fields| {
            let is_entry = fields.kind == HandleKind::Entry;
            (fields.version, is_entry, fields.published_at)
        })
        .max()
        .filter(|(_, is_entry, _)| *is_entry)
        .map(|(version, _, published_at)| ServedEntry {
            version,
            published_at,
        })
}

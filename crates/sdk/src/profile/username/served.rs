// SPDX-License-Identifier: AGPL-3.0-only
//! What a client does with the records a lookup or a search returned: every
//! record is checked through the whole refusal order of spec 3.6.4, a record
//! that fails any step is dropped, and of the records of one account the highest
//! `version` stays (an entry that comes with a higher version of the same account
//! and key is dropped, spec 3.6.5, "Replication of withdrawals"). A withdrawal is
//! kept: the old key still tells whose name it was.

use pigeon_crypto::handle::index_key::{HandleIndexKey, IndexKind};
use pigeon_crypto::identity_records::handle_entry::{HandleEntryContext, VerifiedHandleEntry};
use pigeon_proto::directory::handle_limits::HANDLE_INDEX_KEY_BYTES;
use pigeon_proto::identity_records::NetworkId;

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

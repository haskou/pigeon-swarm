// SPDX-License-Identifier: AGPL-3.0-only
//! What the tests of the seen message ids share: the accounts, the ids and the entries of a set.

use pigeon_core::outbox::{MESSAGE_ID_LEN, MessageId};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::mothers;
use pigeon_store::database::Database;
use pigeon_store::error::StoreError;
use pigeon_store::seen_messages::{
    Insert, OwedAck, Seen, insert_owed_in, insert_shown_in, lookup_in,
};

/// The account of the mother account A.
pub(super) fn account_a() -> AccountId {
    *mothers::account_keys_a().unwrap().account_id()
}

/// The account of the mother account B.
pub(super) fn account_b() -> AccountId {
    *mothers::account_keys_b().unwrap().account_id()
}

/// The message id whose first two bytes are `number`.
pub(super) fn id(number: u16) -> MessageId {
    let mut bytes = [0; MESSAGE_ID_LEN];
    bytes[..2].copy_from_slice(&number.to_be_bytes());
    MessageId::from_bytes(bytes)
}

/// The sender time of a test entry first seen at `first_seen`: a thousand times that, in milliseconds.
pub(super) const fn sender_time(first_seen: u64) -> u64 {
    first_seen * 1_000
}

/// The shown entry that [`show`] writes for `first_seen`.
pub(super) const fn shown(first_seen: u64) -> Seen {
    Seen::Shown {
        first_seen,
        sender_time_ms: sender_time(first_seen),
    }
}

/// An owed acknowledgement first seen at `first_seen` with the sender time `sender_time_ms`, for
/// device 3 with a key hash of `0x44`.
pub(super) fn owed_at(first_seen: u64, sender_time_ms: u64) -> OwedAck {
    OwedAck::new(
        first_seen,
        sender_time_ms,
        [0x44; 32],
        DeviceId::new(3).unwrap(),
        vec![1],
    )
}

/// An owed acknowledgement first seen at `first_seen`, for device 3 with a key hash of `0x44`.
pub(super) fn owed(first_seen: u64) -> OwedAck {
    owed_at(first_seen, sender_time(first_seen))
}

/// Adds the shown entry in a transaction of its own; what the insert came to.
pub(super) fn show_at(
    database: &Database,
    account: &AccountId,
    number: u16,
    (first_seen, sender_time_ms): (u64, u64),
) -> Insert {
    database
        .transaction(|transaction| {
            insert_shown_in(
                transaction,
                account,
                &id(number),
                first_seen,
                sender_time_ms,
            )
        })
        .unwrap()
}

/// Adds the shown entry in a transaction of its own; whether it was new.
pub(super) fn show(database: &Database, account: &AccountId, number: u16, first_seen: u64) -> bool {
    show_at(
        database,
        account,
        number,
        (first_seen, sender_time(first_seen)),
    ) == Insert::Added
}

/// Adds the owed entry in a transaction of its own; whether it was new.
pub(super) fn owe(database: &Database, account: &AccountId, number: u16, first_seen: u64) -> bool {
    database
        .transaction(|transaction| {
            insert_owed_in(transaction, account, &id(number), &owed(first_seen))
        })
        .unwrap()
        == Insert::Added
}

/// What the set holds for the entry, read in a transaction of its own.
pub(super) fn seen(database: &Database, account: &AccountId, number: u16) -> Option<Seen> {
    database
        .transaction(|transaction| lookup_in(transaction, account, &id(number)))
        .map_err(|error: StoreError| error)
        .unwrap()
}

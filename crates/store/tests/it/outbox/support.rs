// SPDX-License-Identifier: AGPL-3.0-only
//! What the outbox tests share: devices of two accounts with real verified
//! device lists, their session addresses and a builder of queued copies.

use pigeon_core::outbox::MessageId;
use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::settings::{OutboxSettings, OutboxValues};
use pigeon_core::outbox::state::{Admission, CopyKind, Trigger};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::record::{SessionRecordAddress, SessionRecordKeyPrefix};
use pigeon_store::database::Database;
use pigeon_store::error::StoreError;
use pigeon_store::outbox::{
    PendingCopy, QueuedCopy, Route, SealedBlob, enqueue_in, finish_in, keep_pending_in,
};

pub(crate) const SEED_A: &[u8] =
    b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
pub(crate) const SEED_B: &[u8] =
    b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

pub(crate) const SEED_C: &[u8] =
    b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";

/// The clock of the tests, in unix seconds.
pub(crate) const NOW: u64 = 1_800_000_000;

/// The account of `seed`.
pub(crate) fn account(seed: &[u8]) -> AccountId {
    let seed = Seed::from_provisioning(seed).unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    *RecordSigner::new(&identity, &identity_pq)
        .unwrap()
        .keys()
        .account_id()
}

/// The session address of device `id` holding `key` in the account of `seed`,
/// from a real verified `DeviceList`.
pub(crate) fn address(seed: &[u8], id: u8, key: DeviceAuthPublicKey) -> SessionRecordAddress {
    SessionRecordAddress::of(&crate::shared::remote_device(seed, id, key)).unwrap()
}

/// The prefix that holds every address of `key` in the account of `seed`.
pub(crate) fn key_prefix(seed: &[u8], key: &DeviceAuthPublicKey) -> SessionRecordKeyPrefix {
    SessionRecordKeyPrefix::of(&account(seed), key)
}

/// A fresh device key.
pub(crate) fn key() -> DeviceAuthPublicKey {
    pigeon_crypto::mothers::device_auth_public_key()
}

/// The id made of two bytes, so a test can queue hundreds of distinct copies.
pub(crate) const fn id(high: u8, low: u8) -> MessageId {
    let mut bytes = [0xEE; 16];
    bytes[0] = high;
    bytes[1] = low;
    MessageId::from_bytes(bytes)
}

/// A mailbox copy of `id`, queued at `at`, with a blob of three bytes.
pub(crate) fn copy(id: MessageId, at: u64) -> QueuedCopy {
    QueuedCopy::new(
        id,
        at,
        Route::Mailbox { network: vec![1] },
        Attempt::Control,
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap()
}

/// A mailbox copy of `id` with a blob of `len` bytes.
pub(crate) fn copy_of_len(id: MessageId, at: u64, len: usize) -> QueuedCopy {
    QueuedCopy::new(
        id,
        at,
        Route::Mailbox { network: vec![1] },
        Attempt::Control,
        SealedBlob::for_tests(&vec![0x5A; len]),
    )
    .unwrap()
}

/// The settings of the defaults with `change` applied.
pub(crate) fn settings(change: impl FnOnce(&mut OutboxValues)) -> OutboxSettings {
    let mut values = OutboxValues::default();
    change(&mut values);
    OutboxSettings::new(values).unwrap()
}

/// The admission an ordinary send queues `copy` under: a control copy as a
/// grant-only answer, a text as a message.
pub(crate) fn admission_of(copy: &QueuedCopy) -> Admission {
    match copy.attempt().kind() {
        CopyKind::Control => Admission::Control,
        CopyKind::Message(_) => Admission::Message,
    }
}

/// Queues `copy` for `address` in a transaction of its own, as an ordinary send
/// ([`admission_of`]).
pub(crate) fn enqueue(
    database: &Database,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    copy: &QueuedCopy,
) -> Result<(), StoreError> {
    enqueue_admitted(database, settings, address, copy, admission_of(copy))
}

/// Queues `copy` for `address` in a transaction of its own, under `admission`.
pub(crate) fn enqueue_admitted(
    database: &Database,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    copy: &QueuedCopy,
    admission: Admission,
) -> Result<(), StoreError> {
    database.transaction(|transaction| enqueue_in(transaction, settings, address, copy, admission))
}

/// How many queued rows the database holds.
pub(crate) fn queued_rows(database: &Database) -> usize {
    database.names_with_prefix("outbox.q.v1.").unwrap().len()
}

/// How many finished records the database holds.
pub(crate) fn finished_rows(database: &Database) -> usize {
    database.names_with_prefix("outbox.t.v1.").unwrap().len()
}

/// A first message copy of `id` queued at `at`, whose text is history row `index`.
pub(crate) fn message_copy(id: MessageId, at: u64, index: u64) -> QueuedCopy {
    QueuedCopy::new(
        id,
        at,
        Route::Mailbox { network: vec![1] },
        Attempt::First {
            history_index: index,
        },
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap()
}

/// The re-sealed copy of `id` queued at `at`, over an intro route, for history row `index`.
pub(crate) fn reseal_copy(id: MessageId, at: u64, index: u64) -> QueuedCopy {
    QueuedCopy::new(
        id,
        at,
        Route::Intro {
            custodian: vec![9, 9],
        },
        Attempt::Reseal {
            history_index: index,
        },
        SealedBlob::for_tests(&[4, 5, 6]),
    )
    .unwrap()
}

/// A node took copy `id` of `address` at `at`, in a transaction of its own.
pub(crate) fn take(
    database: &Database,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    id: &MessageId,
    at: u64,
) {
    database
        .transaction(|transaction| {
            finish_in(
                transaction,
                settings,
                address,
                id,
                Trigger::NodeAccepted,
                at,
            )
        })
        .unwrap();
}

/// Queues the first message copy `id` for `address` and has a node take it at `at`: it awaits its
/// acknowledgement, round one, sent at `at`.
pub(crate) fn awaiting_first(
    database: &Database,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    id: MessageId,
    at: u64,
    index: u64,
) {
    enqueue(database, settings, address, &message_copy(id, NOW, index)).unwrap();
    take(database, settings, address, &id, at);
}

/// How many awaiting records the database holds.
pub(crate) fn awaiting_rows(database: &Database) -> usize {
    database.names_with_prefix("outbox.s.v1.").unwrap().len()
}

/// How many pending rows the database holds.
pub(crate) fn pending_rows(database: &Database) -> usize {
    database.names_with_prefix("outbox.p.v1.").unwrap().len()
}

/// A pending text `id` written at `at` as history row `index`, sent in network `[1]`.
pub(crate) fn pending_copy(id: MessageId, at: u64, index: u64) -> PendingCopy {
    PendingCopy::new(id, at, index, vec![1]).unwrap()
}

/// Keeps the text `copy` for `address` in a transaction of its own.
pub(crate) fn keep(
    database: &Database,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    copy: PendingCopy,
) -> Result<(), StoreError> {
    database.transaction(|transaction| {
        keep_pending_in(transaction, settings, &[(address.clone(), copy)])
    })
}

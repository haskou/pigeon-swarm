// SPDX-License-Identifier: AGPL-3.0-only
//! The end of the use of one network on this device, on a real `SQLCipher` file: which rows it
//! moves, deletes and ends, which rows it leaves byte for byte, what refuses it, and that a stop
//! leaves the old state whole. The new use of the network is in [`wake`].

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside a #[test] function unwrap like the tests"
)]

mod wake;

use std::collections::BTreeSet;
use std::panic::{AssertUnwindSafe, catch_unwind};

use pigeon_core::history::row_id::RowId;
use pigeon_core::outbox::MessageId;
use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::outbox::state::{Admission, CopyKind, DeliveryState, DropReason, Round, Trigger};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_crypto::write_grant::GrantNode;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::database::Database;
use pigeon_store::error::{MailboxError, StoreError};
use pigeon_store::network_end::{EndedNetwork, NetworkEnd, WhenRevocationWaits, end_network_in};
use pigeon_store::outbox::{
    NewUnsentText, PendingCopy, QueuedCopy, Route, SealedBlob, delivery_state, enqueue_in,
    finish_in, keep_pending_in, reseal_in, store_unsent_in,
};
use pigeon_store::own_mailboxes;
use pigeon_store::revocation_unreached::{UnreachedError, add_in};
use pigeon_store::seen_messages::{
    Insert, OwedAck, Seen, insert_owed_in, insert_shown_in, lookup_in,
};

use crate::mailbox_common::{hex, mailbox_key, network, write_key};
use crate::outbox::support::{NOW, SEED_A, SEED_B, account, address, key};
use crate::shared::Profile;

/// The record of the networks the newest revocation has not reached.
const UNREACHED: &str = "own.revocation_unreached.v1";

/// Two networks where the id of the first is the start of the id of the second.
const ENDED: &[u8] = b"net";
const OTHER: &[u8] = b"net-2";

/// The peer id of a node.
const NODE: &[u8] = &[0x00, 0x24, 0x08, 0x01];

/// Every row of the database, name and value, in name order.
fn rows(database: &Database) -> Vec<(String, Vec<u8>)> {
    let names = database.names_with_prefix("").unwrap();
    names
        .into_iter()
        .map(|name| {
            let value = database.get(&name).unwrap().unwrap().to_vec();
            (name, value)
        })
        .collect()
}

/// Whether the record `name` is one of the network `id`, by its name.
fn is_named_for(name: &str, id: &[u8]) -> bool {
    name.split('.').any(|part| part == hex(id))
}

/// Ends the use of `id` in a transaction of its own.
fn end_as(
    database: &Database,
    id: &[u8],
    when: WhenRevocationWaits,
) -> Result<NetworkEnd, UnreachedError> {
    let settings = OutboxSettings::default();
    database.transaction(|transaction| {
        end_network_in(transaction, &settings, &network(id), when, NOW + 9)
    })
}

/// As [`end_as`], refused while a revocation waits.
fn end(database: &Database, id: &[u8]) -> Result<NetworkEnd, UnreachedError> {
    end_as(database, id, WhenRevocationWaits::Refuse)
}

/// What the end took away, when it ended the use.
fn ended(outcome: Result<NetworkEnd, UnreachedError>) -> EndedNetwork {
    match outcome.unwrap() {
        NetworkEnd::Ended(ended) => ended,
        other => panic!("the use did not end: {other:?}"),
    }
}

/// Gives the device a mailbox in `id` with a registered record and an admission token record.
fn use_network(profile: &Profile, id: &[u8]) {
    let (database, root) = (&profile.database, &profile.root_key);
    let (mailbox, write) = (mailbox_key(root), write_key(root));
    own_mailboxes::create(database, root, &network(id), &mailbox, &write, 4).unwrap();
    let stored = own_mailboxes::load(database, root, &network(id))
        .unwrap()
        .unwrap();
    let node = GrantNode::new(b"the address").unwrap();
    own_mailboxes::mark_registered(database, &stored, NODE, &node).unwrap();
    // The end goes by the name of the record and never reads the token.
    for issuer in ["aa", "bb"] {
        let name = format!("admission.token.v1.{}.{issuer}", hex(id));
        database.put(&name, b"a token record").unwrap();
    }
}

/// A profile that uses both networks.
fn profile() -> Profile {
    let profile = Profile::new();
    use_network(&profile, ENDED);
    use_network(&profile, OTHER);
    profile
}

/// The copy ids of a network: `kind` is the place in [`ENDS`].
const fn copy_id(net: u8, kind: u8) -> MessageId {
    let mut bytes = [0x77; 16];
    bytes[0] = net;
    bytes[1] = kind;
    MessageId::from_bytes(bytes)
}

fn queued(id: MessageId, net: &[u8], attempt: Attempt) -> QueuedCopy {
    let route = match attempt {
        Attempt::Reseal { .. } => Route::Intro {
            network: net.to_vec(),
            custodian: vec![9, 9],
        },
        _ => Route::Mailbox {
            network: net.to_vec(),
        },
    };
    QueuedCopy::new(id, NOW, route, attempt, SealedBlob::for_tests(&[1, 2, 3])).unwrap()
}

/// Every state a copy can wait in, and the one the end of its network leaves it in.
const ENDS: [(DeliveryState, DeliveryState); 6] = [
    (
        DeliveryState::Pending,
        DeliveryState::Dropped(DropReason::NetworkEndedUnsent),
    ),
    (
        DeliveryState::Queued(CopyKind::Control),
        DeliveryState::Dropped(DropReason::NetworkEndedQueued),
    ),
    (
        DeliveryState::Queued(CopyKind::Message(Round::First)),
        DeliveryState::Dropped(DropReason::NetworkEndedQueued),
    ),
    (
        DeliveryState::Queued(CopyKind::Message(Round::Reseal)),
        DeliveryState::Sent,
    ),
    (
        DeliveryState::AwaitingAck(Round::First),
        DeliveryState::Sent,
    ),
    (
        DeliveryState::AwaitingAck(Round::Reseal),
        DeliveryState::Sent,
    ),
];

/// One copy in each state of [`ENDS`] for `device`, sent in the network `id`.
fn plant_copies(database: &Database, device: &SessionRecordAddress, net: u8, id: &[u8]) {
    let settings = &OutboxSettings::default();
    let first = Attempt::First { history_index: 0 };
    let reseal = Attempt::Reseal { history_index: 0 };
    database
        .transaction(|transaction| {
            let queue = |kind, attempt, admission| {
                let copy = queued(copy_id(net, kind), id, attempt);
                enqueue_in(transaction, settings, device, &copy, admission)
            };
            let take = |kind| {
                let taken = Trigger::NodeAccepted;
                finish_in(
                    transaction,
                    settings,
                    device,
                    &copy_id(net, kind),
                    taken,
                    NOW,
                )
            };
            let reseal = |kind| {
                let copy = queued(copy_id(net, kind), id, reseal);
                reseal_in(transaction, settings, device, &copy)
            };
            let pending = PendingCopy::new(copy_id(net, 0), NOW, 0, id.to_vec())?;
            keep_pending_in(transaction, settings, &[(device.clone(), pending)])?;
            queue(1, Attempt::Control, Admission::Control)?;
            for kind in 2..6 {
                queue(kind, first, Admission::Message)?;
            }
            for kind in 3..6 {
                take(kind)?;
            }
            reseal(3)?;
            reseal(5)?;
            take(5)?;
            Ok::<_, StoreError>(())
        })
        .unwrap();
}

/// The states of the copies of [`plant_copies`].
fn states(database: &Database, device: &SessionRecordAddress, net: u8) -> Vec<DeliveryState> {
    (0..6)
        .map(|kind| {
            delivery_state(database, device, &copy_id(net, kind))
                .unwrap()
                .unwrap()
        })
        .collect()
}

fn plant_unsent(database: &Database, account: &AccountId, row: u8, id: &[u8]) {
    let settings = OutboxSettings::default();
    let new = NewUnsentText {
        id: RowId::from_bytes([row; 16]),
        time_ms: NOW * 1000,
        network: id,
        text: b"a text that was not sent",
    };
    database
        .transaction(|transaction| store_unsent_in(transaction, &settings, account, &new, None))
        .unwrap();
}

fn plant_owed(database: &Database, account: &AccountId, message: MessageId, id: &[u8]) {
    let device = DeviceId::new(3).unwrap();
    let owed = OwedAck::new(NOW, NOW * 1000, [0x44; 32], device, id.to_vec());
    let added = database
        .transaction(|transaction| insert_owed_in(transaction, account, &message, &owed))
        .unwrap();
    assert_eq!(added, Insert::Added);
}

fn seen(database: &Database, account: &AccountId, message: MessageId) -> Seen {
    let read = database.transaction(|transaction| lookup_in(transaction, account, &message));
    Result::<_, StoreError>::unwrap(read).unwrap()
}

/// Writes down that the newest revocation has not reached the networks `ids`.
fn revocation_waits(database: &Database, ids: &[&[u8]]) {
    let networks: BTreeSet<NetworkId> = ids.iter().map(|id| network(id)).collect();
    database
        .transaction(|transaction| add_in(transaction, &networks))
        .unwrap();
}

#[test]
fn the_end_moves_the_mailbox_to_its_rest_and_deletes_what_signs_or_admits() {
    let profile = profile();
    let database = &profile.database;
    let before = rows(database);
    let own = format!("mailbox.own.v1.{}", hex(ENDED));
    let stored = database.get(&own).unwrap().unwrap().to_vec();

    let outcome = ended(end(database, ENDED));

    assert_eq!(
        outcome,
        EndedNetwork {
            unsent_texts: 0,
            copies: 0,
            networks_left: 1,
            revocation_waits: false,
        }
    );
    let rest = format!("mailbox.rest.v1.{}", hex(ENDED));
    assert_eq!(database.get(&rest).unwrap().unwrap().to_vec(), stored);
    let mailbox_id = own_mailboxes::load(database, &profile.root_key, &network(OTHER))
        .unwrap()
        .unwrap()
        .mailbox_id();
    let after = rows(database);
    let of_other = |(name, _): &&(String, Vec<u8>)| {
        !is_named_for(name, ENDED) && !name.starts_with("mailbox.write-key.v1.")
    };
    assert!(
        after
            .iter()
            .filter(of_other)
            .eq(before.iter().filter(of_other))
    );
    let left: Vec<&str> = after
        .iter()
        .filter(|(name, _)| is_named_for(name, ENDED))
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(left, [rest.as_str()]);
    let keys = database.names_with_prefix("mailbox.write-key.v1.").unwrap();
    let of_the_other = format!(
        "mailbox.write-key.v1.{}.{:016x}",
        hex(mailbox_id.as_bytes()),
        4
    );
    assert_eq!(keys, [of_the_other]);
    let in_use = own_mailboxes::networks(database).unwrap();
    assert_eq!(in_use, [network(OTHER)]);
}

#[test]
fn a_network_that_is_not_in_use_changes_nothing_and_says_so() {
    let profile = profile();
    let database = &profile.database;
    let before = rows(database);

    assert_eq!(end(database, b"never used"), Ok(NetworkEnd::NotInUse));
    assert_eq!(rows(database), before);

    ended(end(database, ENDED));
    let after = rows(database);
    // Not in use comes first: a second end does not ask about a revocation.
    revocation_waits(database, &[ENDED]);
    assert_eq!(end(database, ENDED), Ok(NetworkEnd::NotInUse));
    database.delete(UNREACHED).unwrap();
    assert_eq!(rows(database), after);

    let last = ended(end(database, OTHER));
    assert_eq!(last.networks_left, 0);
}

#[test]
fn every_copy_and_acknowledgement_of_the_network_ends_and_no_other_row_changes() {
    let profile = profile();
    let database = &profile.database;
    let devices = [address(SEED_A, 1, key()), address(SEED_B, 1, key())];
    let accounts = [account(SEED_A), account(SEED_B)];
    for (device, sender) in devices.iter().zip(&accounts) {
        plant_copies(database, device, 1, ENDED);
        plant_copies(database, device, 2, OTHER);
        plant_owed(database, sender, copy_id(1, 9), ENDED);
        plant_owed(database, sender, copy_id(2, 9), OTHER);
        assert_eq!(states(database, device, 1), ENDS.map(|(held, _)| held));
    }
    plant_unsent(database, &accounts[0], 1, ENDED);
    plant_unsent(database, &accounts[1], 2, ENDED);
    plant_unsent(database, &accounts[1], 3, OTHER);
    let before = rows(database);

    let outcome = ended(end(database, ENDED));

    assert_eq!((outcome.unsent_texts, outcome.copies), (2, 12));
    for (device, sender) in devices.iter().zip(&accounts) {
        assert_eq!(states(database, device, 1), ENDS.map(|(_, ended)| ended));
        assert_eq!(states(database, device, 2), ENDS.map(|(held, _)| held));
        let shown = Seen::Shown {
            first_seen: NOW,
            sender_time_ms: NOW * 1000,
        };
        assert_eq!(seen(database, sender, copy_id(1, 9)), shown);
        assert!(matches!(
            seen(database, sender, copy_id(2, 9)),
            Seen::Owed(owed) if owed.network() == OTHER
        ));
        // The same text again is not new: it is shown once.
        let again = database.transaction(|transaction| {
            insert_shown_in(transaction, sender, &copy_id(1, 9), NOW + 20, NOW * 1000)
        });
        assert_eq!(again, Ok(Insert::Present));
    }
    // Of the rows of before, only rows of the ended network are gone or changed.
    let after = rows(database);
    let changed: Vec<&(String, Vec<u8>)> =
        before.iter().filter(|row| !after.contains(row)).collect();
    let of_waiting = |prefix: &str| {
        let of_prefix = changed.iter().filter(|(name, _)| name.starts_with(prefix));
        of_prefix.count()
    };
    let families = [
        "outbox.p.",
        "outbox.q.",
        "outbox.s.",
        "outbox.u.",
        "seen-message.",
    ];
    assert_eq!(families.map(of_waiting), [2, 6, 4, 2, 2]);
    assert_eq!(of_waiting("outbox."), 14);
    let finished = database.names_with_prefix("outbox.t.v1.").unwrap();
    assert_eq!(finished.len(), 12);
}

#[test]
fn a_mailbox_beside_a_resting_one_and_a_damaged_mailbox_are_refused_and_nothing_moves() {
    let profile = profile();
    let database = &profile.database;
    let malformed = Err(UnreachedError::Store(StoreError::Mailbox(
        MailboxError::OwnMailboxMalformed,
    )));
    let own = format!("mailbox.own.v1.{}", hex(ENDED));
    let stored = database.get(&own).unwrap().unwrap().to_vec();
    let rest = format!("mailbox.rest.v1.{}", hex(ENDED));
    database.put(&rest, &stored).unwrap();
    let before = rows(database);
    assert_eq!(end(database, ENDED), malformed);
    assert_eq!(rows(database), before);

    database.delete(&rest).unwrap();
    database.put(&own, &stored[..102]).unwrap();
    let before = rows(database);
    assert_eq!(end(database, ENDED), malformed);
    assert_eq!(rows(database), before);
}

#[test]
fn a_waiting_revocation_refuses_the_end_unless_the_caller_goes_on_and_its_record_stays() {
    let profile = profile();
    let database = &profile.database;
    revocation_waits(database, &[ENDED]);
    let record = database.get(UNREACHED).unwrap().unwrap().to_vec();
    let before = rows(database);

    let refused = NetworkEnd::RevocationWaits {
        record_unreadable: false,
    };
    assert_eq!(end(database, ENDED), Ok(refused));
    assert_eq!(rows(database), before);

    // It waits for the other network no more than before.
    assert!(!ended(end(database, OTHER)).revocation_waits);
    let went_on = ended(end_as(database, ENDED, WhenRevocationWaits::GoOn));
    assert!(went_on.revocation_waits);
    let kept = database.get(UNREACHED).unwrap().unwrap().to_vec();
    assert_eq!(kept, record);
}

#[test]
fn a_record_of_the_revocation_that_does_not_read_counts_as_a_waiting_one() {
    let profile = profile();
    let database = &profile.database;
    database.put(UNREACHED, &[2]).unwrap();
    let before = rows(database);

    let refused = NetworkEnd::RevocationWaits {
        record_unreadable: true,
    };
    assert_eq!(end(database, ENDED), Ok(refused));
    assert_eq!(rows(database), before);

    let went_on = ended(end_as(database, ENDED, WhenRevocationWaits::GoOn));
    assert!(went_on.revocation_waits);
    assert_eq!(database.get(UNREACHED).unwrap().unwrap().to_vec(), [2]);
}

/// A stop after the last write of the end and before its commit leaves the old state whole, which no
/// earlier stop can do worse: every write is in the one transaction.
#[test]
fn a_stop_before_the_commit_leaves_the_old_state_whole_and_one_after_it_the_new() {
    let mut profile = profile();
    let device = address(SEED_A, 1, key());
    plant_copies(&profile.database, &device, 1, ENDED);
    plant_owed(&profile.database, &account(SEED_A), copy_id(1, 9), ENDED);
    plant_unsent(&profile.database, &account(SEED_A), 1, ENDED);
    let before = rows(&profile.database);
    let settings = OutboxSettings::default();
    let (id, refuse) = (network(ENDED), WhenRevocationWaits::Refuse);

    let failed = profile.database.transaction(|transaction| {
        end_network_in(transaction, &settings, &id, refuse, NOW)?;
        Err::<(), _>(UnreachedError::Changed)
    });
    assert_eq!(failed, Err(UnreachedError::Changed));
    profile.restart();
    assert_eq!(rows(&profile.database), before);

    let stopped = catch_unwind(AssertUnwindSafe(|| {
        profile.database.transaction(|transaction| {
            end_network_in(transaction, &settings, &id, refuse, NOW)?;
            std::panic::resume_unwind(Box::new("a stop before the commit"));
            #[expect(unreachable_code, reason = "it gives the closure its type")]
            Ok::<(), UnreachedError>(())
        })
    }));
    assert!(stopped.is_err());
    profile.restart();
    assert_eq!(rows(&profile.database), before);

    ended(end(&profile.database, ENDED));
    let after = rows(&profile.database);
    profile.restart();
    assert_eq!(rows(&profile.database), after);
    assert_eq!(
        states(&profile.database, &device, 1),
        ENDS.map(|(_, ended)| ended)
    );
}

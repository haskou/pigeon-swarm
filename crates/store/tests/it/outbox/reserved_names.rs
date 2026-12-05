// SPDX-License-Identifier: AGPL-3.0-only
//! The generic writers and deleters refuse the namespace of the outbox, so no
//! caller can queue chosen bytes for a contact's device or remove a queued copy
//! or a finished record; another name is written and removed.

use pigeon_store::error::{OutboxError, StoreError};

use super::support::{NOW, SEED_A, address, copy, enqueue, id, key, queued_rows, settings};
use crate::shared::Profile;
use pigeon_core::outbox::state::{DeliveryState, Trigger};
use pigeon_store::outbox::{delivery_state, finish_in, head_of_line};

const RESERVED: StoreError = StoreError::Outbox(OutboxError::ReservedRecordName);

const NAMES: [&str; 4] = [
    "outbox.q.v1.anything",
    "outbox.t.v1.anything",
    "outbox.",
    "outbox.future.v9.x",
];

#[test]
fn every_generic_writer_of_the_database_refuses_an_outbox_name() {
    let profile = Profile::new();
    let database = &profile.database;
    for name in NAMES {
        assert_eq!(database.put(name, b"x"), Err(RESERVED), "{name}");
        assert_eq!(database.put_if_absent(name, b"x"), Err(RESERVED), "{name}");
        assert_eq!(
            database.replace_if(name, b"x", b"y"),
            Err(RESERVED),
            "{name}"
        );
        assert_eq!(database.get(name).unwrap(), None, "{name} was not written");
    }
}

#[test]
fn every_generic_writer_of_a_transaction_refuses_an_outbox_name_and_rolls_back() {
    let profile = Profile::new();
    let database = &profile.database;
    for name in NAMES {
        let put_if_absent = database.transaction(|transaction| {
            transaction.put_if_absent("kept.if.committed", b"x")?;
            transaction.put_if_absent(name, b"x")
        });
        let replace_if =
            database.transaction(|transaction| transaction.replace_if(name, b"x", b"y"));
        assert_eq!(put_if_absent, Err(RESERVED), "{name}");
        assert_eq!(replace_if, Err(RESERVED), "{name}");
    }
    assert_eq!(database.get("kept.if.committed").unwrap(), None);
    assert_eq!(queued_rows(database), 0);
}

#[test]
fn the_comparison_is_byte_exact_and_a_neighbour_name_is_written() {
    let profile = Profile::new();
    let database = &profile.database;
    for name in ["OUTBOX.q.v1.x", "outbox", "xoutbox.q.v1.x"] {
        assert_eq!(database.put_if_absent(name, b"x"), Ok(true), "{name}");
    }
}

#[test]
fn no_generic_delete_removes_a_queued_copy_or_a_finished_record() {
    let profile = Profile::new();
    let database = &profile.database;
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    enqueue(database, &all, &device, &copy(id(1, 0), NOW)).unwrap();
    let queued = database.names_with_prefix("outbox.q.v1.").unwrap();
    assert_eq!(queued.len(), 1);
    let name = queued[0].as_str();
    let state_before = delivery_state(database, &device, &id(1, 0)).unwrap();

    assert_eq!(database.delete(name), Err(RESERVED));
    assert_eq!(
        database.transaction(|transaction| transaction.delete(name)),
        Err(RESERVED)
    );
    assert_eq!(
        database.transaction(|transaction| transaction.delete_if_present(name, name)),
        Err(RESERVED)
    );
    for other in NAMES {
        assert_eq!(database.delete(other), Err(RESERVED), "{other}");
    }

    assert_eq!(queued_rows(database), 1);
    assert_eq!(
        delivery_state(database, &device, &id(1, 0)).unwrap(),
        state_before
    );
    assert!(head_of_line(database, &device).unwrap().copy.is_some());

    // A finished record is not deletable either: its id would be free again.
    database
        .transaction(|transaction| {
            finish_in(
                transaction,
                &all,
                &device,
                &id(1, 0),
                Trigger::NodeAccepted,
                NOW,
            )
        })
        .unwrap();
    let finished = database.names_with_prefix("outbox.t.v1.").unwrap();
    assert_eq!(finished.len(), 1);
    assert_eq!(database.delete(&finished[0]), Err(RESERVED));
    assert_eq!(
        database.transaction(|transaction| transaction.delete(&finished[0])),
        Err(RESERVED)
    );
    assert_eq!(
        delivery_state(database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::Sent)
    );
}

#[test]
fn a_neighbour_name_is_still_deleted_by_the_generic_deletes() {
    let profile = Profile::new();
    let database = &profile.database;
    for name in ["OUTBOX.q.v1.x", "outbox", "xoutbox.q.v1.x"] {
        database.put(name, b"x").unwrap();
        assert_eq!(database.delete(name), Ok(()), "{name}");
        assert_eq!(database.get(name).unwrap(), None, "{name}");
        database.put(name, b"x").unwrap();
        assert_eq!(
            database.transaction(|transaction| transaction.delete(name)),
            Ok(true),
            "{name}"
        );
        database.put(name, b"x").unwrap();
        database.put("outbox-required", b"r").unwrap();
        assert_eq!(
            database
                .transaction(|transaction| transaction.delete_if_present(name, "outbox-required")),
            Ok(true),
            "{name}"
        );
    }
}

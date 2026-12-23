// SPDX-License-Identifier: AGPL-3.0-only
//! No generic delete removes a queued copy or a finished record of the outbox
//! (the table of reserved names is in `tests/it/reserved_names.rs`): its rows end
//! only through the table of the outbox.

use pigeon_core::outbox::state::{DeliveryState, Trigger};
use pigeon_store::error::StoreError;
use pigeon_store::outbox::{delivery_state, finish_in, head_of_line};

use super::support::{NOW, SEED_A, address, copy, enqueue, id, key, queued_rows, settings};
use crate::shared::Profile;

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

    assert_eq!(database.delete(name), Err(StoreError::ReservedRecordName));
    assert_eq!(
        database.transaction(|transaction| transaction.delete(name)),
        Err(StoreError::ReservedRecordName)
    );
    assert_eq!(
        database.transaction(|transaction| transaction.delete_if_present(name, name)),
        Err(StoreError::ReservedRecordName)
    );

    assert_eq!(queued_rows(database), 1);
    assert_eq!(
        delivery_state(database, &device, &id(1, 0)).unwrap(),
        state_before
    );
    assert!(
        head_of_line(database, &device, |_| false)
            .unwrap()
            .copy
            .is_some()
    );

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
    assert_eq!(
        database.delete(&finished[0]),
        Err(StoreError::ReservedRecordName)
    );
    assert_eq!(
        database.transaction(|transaction| transaction.delete(&finished[0])),
        Err(StoreError::ReservedRecordName)
    );
    assert_eq!(
        delivery_state(database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::Sent)
    );
}

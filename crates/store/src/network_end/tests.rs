// SPDX-License-Identifier: AGPL-3.0-only
//! The rows that only a unit test can plant: a waiting row of the network that does not read back.

use pigeon_core::history::row_id::RowId;
use pigeon_core::outbox::MessageId;
use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::state::{Admission, Trigger};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::mothers;
use pigeon_crypto::session::record::SessionRecordAddress;

use super::*;
use crate::database::RawRecords;
use crate::error::StoreError;
use crate::outbox::{
    NewUnsentText, PendingCopy, QueuedCopy, Route, SealedBlob, enqueue_in, finish_in,
    keep_pending_in, store_unsent_in,
};
use crate::seen_messages::{OwedAck, insert_owed_in};
use crate::test_fixture::{Profile, remote_device};

const SEED: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const NOW: u64 = 1_800_000_000;
const NETWORK: &[u8] = b"net";

/// One row of each family that waits in the network, each from the writer of its family.
fn plant_waiting_rows(transaction: &Transaction<'_>) -> Result<(), StoreError> {
    let settings = OutboxSettings::default();
    let remote = remote_device(SEED, 1, mothers::device_auth_public_key());
    let device = SessionRecordAddress::of(&remote).unwrap();
    let id = |low| MessageId::from_bytes([low; 16]);
    let pending = PendingCopy::new(id(1), NOW, 0, NETWORK.to_vec())?;
    keep_pending_in(transaction, &settings, &[(device.clone(), pending)])?;
    for low in [2, 3] {
        let copy = QueuedCopy::new(
            id(low),
            NOW,
            Route::Mailbox {
                network: NETWORK.to_vec(),
            },
            Attempt::First { history_index: 0 },
            SealedBlob::for_tests(&[1]),
        )?;
        enqueue_in(transaction, &settings, &device, &copy, Admission::Message)?;
    }
    let taken = Trigger::NodeAccepted;
    finish_in(transaction, &settings, &device, &id(3), taken, NOW)?;
    let unsent = NewUnsentText {
        id: RowId::from_bytes([4; 16]),
        time_ms: NOW,
        network: NETWORK,
        text: b"a text",
    };
    store_unsent_in(transaction, &settings, remote.account_id(), &unsent, None)?;
    let of_device = DeviceId::new(1).unwrap();
    let owed = OwedAck::new(NOW, NOW * 1000, [0x44; 32], of_device, NETWORK.to_vec());
    insert_owed_in(transaction, remote.account_id(), &id(5), &owed).map(drop)
}

#[test]
fn a_waiting_row_that_does_not_read_back_has_no_network_and_stays_as_it_is() {
    let profile = Profile::new();
    let database = &profile.database;
    database.transaction(plant_waiting_rows).unwrap();
    let mut damaged = Vec::new();
    for family in [
        "outbox.p.",
        "outbox.q.",
        "outbox.s.",
        "outbox.u.",
        "seen-message.v1.o.",
    ] {
        let names = database.names_with_prefix(family).unwrap();
        assert_eq!(names.len(), 1, "{family}");
        let mut value = database.get(&names[0]).unwrap().unwrap().to_vec();
        value.push(0);
        RawRecords::put(database, &names[0], &value).unwrap();
        damaged.push((names[0].clone(), value));
    }
    let network = NetworkId::new(NETWORK.to_vec()).unwrap();
    let settings = OutboxSettings::default();

    let ended: Result<_, StoreError> = database.transaction(|transaction| {
        let unsent = outbox::delete_unsent_of_network_in(transaction, &network)?;
        let copies = outbox::end_copies_of_network_in(transaction, &settings, &network, NOW)?;
        seen_messages::settle_network_in(transaction, &network)?;
        Ok((unsent, copies))
    });

    assert_eq!(ended, Ok((0, 0)));
    for (name, value) in damaged {
        assert_eq!(
            database.get(&name).unwrap().map(|kept| kept.to_vec()),
            Some(value),
            "{name}"
        );
    }
}

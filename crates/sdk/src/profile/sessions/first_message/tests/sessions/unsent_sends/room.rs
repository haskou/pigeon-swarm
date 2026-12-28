// SPDX-License-Identifier: AGPL-3.0-only
//! The room of the send of an unsent text: with the unsent texts at each of their bounds and
//! nothing else in the outbox, the shortest and the longest text go to every device of a contact,
//! before the first answer of the contact and after it.

use pigeon_core::history::row_id::RowId;
use pigeon_core::outbox::{
    MAX_QUEUED_VALUE_BYTES,
    settings::{OutboxSettings, OutboxValues},
};
use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;
use pigeon_store::{
    error::OutboxError,
    outbox::{NewUnsentText, store_unsent_in},
};

use super::{
    super::{
        confirmation::{alices_devices, alices_list, send_through, serve_list},
        history::node_of,
        outbox_paths::keep_grant_of,
        reseal::records_of,
        revoked_support::key_of,
    },
    *,
};

/// The bound that the unsent texts fill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bound {
    Account,
    Total,
    Bytes,
}

impl Bound {
    /// The smallest caps the ranges allow, for the bound alone.
    fn settings(self) -> OutboxSettings {
        let defaults = OutboxValues::default();
        let values = match self {
            Self::Account | Self::Total => OutboxValues {
                per_device: 16,
                per_account: 16,
                total: 32,
                ..defaults
            },
            Self::Bytes => OutboxValues {
                bytes: 16 * MAX_QUEUED_VALUE_BYTES as u64,
                ..defaults
            },
        };
        OutboxSettings::new(values).unwrap()
    }
}

/// Stores one more unsent text for `account` under the settings of `owner`, whether or not it is
/// a contact. `false` when the outbox has no room for it.
fn one_more(owner: &Party, account: &AccountId, text: &[u8]) -> bool {
    let settings = owner.profile.outbox_settings();
    let new = NewUnsentText {
        id: RowId::fresh(),
        time_ms: 1,
        network: b"public",
        text,
    };
    let stored = owner
        .profile
        .database
        .transaction(|transaction| store_unsent_in(transaction, &settings, account, &new, None));
    match stored {
        Ok(()) => true,
        Err(StoreError::Outbox(OutboxError::OutboxFull(_))) => false,
        Err(other) => panic!("{other}"),
    }
}

/// Fills the unsent texts of `owner` to `bound`, for Bob and for `carol`, and says how many it
/// stored.
fn fill(owner: &Party, bound: Bound, bob: &AccountId, carol: &AccountId) -> usize {
    let before = unsent_rows(owner).len();
    let mut size = if bound == Bound::Bytes {
        MAX_TEXT_BYTES
    } else {
        1
    };
    while size > 0 {
        let text = vec![b'x'; size];
        while one_more(owner, bob, &text) {}
        while bound == Bound::Total && one_more(owner, carol, &text) {}
        size /= 2;
    }
    unsent_rows(owner).len() - before
}

/// Bob with `count` devices, in the order of their ids, and what serves the bundle of each.
async fn bobs(count: u8, clock: &pigeon_platform::clock::ManualClock) -> Vec<Party> {
    let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
    let mut devices = Vec::new();
    for id in 1..=count {
        devices.push(Box::pin(party_in("bob", 3, id, &environment)).await);
    }
    let mut listed = alices_devices(&devices[0]);
    for device in &devices[1..] {
        listed
            .add(device.account.device_id(), key_of(device))
            .unwrap();
    }
    let list = alices_list(&devices[0], FIRST_VERSION + 1, &listed);
    let document = devices[0].identity_doc.clone();
    for device in &mut devices {
        let permit = crate::port::SendPermit::for_test();
        device
            .served
            .publish_record_proto(RecordKind::IdentityDoc, document.clone(), permit)
            .await
            .unwrap();
        serve_list(device, list.clone()).await;
    }
    devices
}

/// With the unsent texts at each bound, the shortest and the longest text go from `alice` to each
/// of the `devices` of `bob`. `chat` says in a failure what the chat holds already.
async fn each_text_goes_at_each_bound(
    run: &mut Kept<'_>,
    alice: &Party,
    [bob, carol]: [&AccountId; 2],
    devices: usize,
    chat: &str,
) {
    for bound in [Bound::Account, Bound::Total, Bound::Bytes] {
        for length in [1, MAX_TEXT_BYTES] {
            let case = format!("{chat}, {bound:?}, {length} bytes, {devices} devices");
            alice.profile.set_outbox_settings(bound.settings());
            let row = stored(run, &vec![b'x'; length]);
            assert!(fill(alice, bound, bob, carol) >= 7, "{case}");

            let sent = Box::pin(send_unsent(run, row)).await;

            let sent = sent.unwrap_or_else(|error| panic!("{case}: {error}"));
            assert_eq!(sent.devices().len(), devices, "{case}");
            assert!(sent.taken_for_every_device(), "{case}: {sent:?}");
            // The next round starts with an empty outbox.
            let texts = alice.profile.unsent_texts(bob).unwrap().texts;
            let others = alice.profile.unsent_texts(carol).unwrap().texts;
            for text in texts.into_iter().chain(others) {
                alice.profile.delete_unsent(&text.id()).unwrap();
            }
            alice.profile.delete_history_crypto(bob).unwrap();
            assert_eq!(unsent_rows(alice), [], "{case}");
        }
    }
}

#[tokio::test]
async fn unsent_texts_at_their_bound_leave_room_for_the_send_of_each() {
    let carol = party("carol", 3).await.account_id();
    for count in [1, 3] {
        let clock = start();
        let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
        let mut alice = party_in("alice", 3, 1, &environment).await;
        let mut records = records_of(&mut alice);
        let mut devices = bobs(count, &clock).await;
        let node = node_of(&mut devices[0]);
        let mut run = Kept::stored(&alice, &devices[0], node, clock).await;
        let bob = devices[0].account_id();
        let mut next: Vec<MemoryDirectory> = devices[1..]
            .iter_mut()
            .map(|device| {
                let empty = DirectoryClient::new(MemoryDirectory::default());
                std::mem::replace(&mut device.served, empty).into_node()
            })
            .rev()
            .collect();
        // Each device has a node of its own: the commit for one brings the node of the next.
        let directory = std::sync::Arc::clone(&run.directory);
        let _hook = test_hook::set(move || {
            if let Some(next) = next.pop() {
                *directory.lock().unwrap() = next;
            }
        });

        run.send(b"hello").await.unwrap();
        let first = run.mesh.stored_intros();
        assert_eq!(first.len(), usize::from(count));
        let accounts = [&bob, &carol];
        each_text_goes_at_each_bound(&mut run, &alice, accounts, count.into(), "no reply").await;

        for (intro, device) in first.iter().zip(&devices) {
            open(device, &intro.blob).unwrap();
            let reply = Box::pin(send_through(device, &mut records, &alice, b"a reply")).await;
            open(&alice, &reply.unwrap()).unwrap();
            keep_grant_of(&alice, device);
        }
        each_text_goes_at_each_bound(&mut run, &alice, accounts, count.into(), "answered").await;
    }
}

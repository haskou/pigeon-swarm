// SPDX-License-Identifier: AGPL-3.0-only
//! A read beside a held command shows a state that was committed: the whole state before a commit
//! or the whole state after it, never a part of one.

use std::pin::pin;

use pigeon_crypto::{device_auth::DeviceAuthKey, mothers};
use pigeon_platform::monotonic::ManualMonotonicClock;

use super::{
    super::{
        closing::{
            held_mesh::{Held, Holds, handle_over},
            text::{Conversation, keep_own_records},
        },
        contact_list::{added_as, home_with},
        fixture::{card_of, network, roles, until, within},
        net::{OpensAtTheEnd, Script},
        recheck::{PAST_EVERY_INTERVAL, removal},
        usernames::bob,
    },
    bob_id, home_with_bob, in_time, still_runs,
};
use crate::{
    ContactCard, OwnDeviceNoticeKind,
    error::SdkError,
    handle::{
        ContactListPageSize, Handle, HandleError, HistoryMessage, HistoryPageSize, OutgoingText,
        OwnDeviceChange,
    },
    identifiers::AccountId,
    messenger::RowDelivery,
    test_profile_net::{ADDRESS_ONE, ADDRESS_TWO, Peer, Served},
    test_support::mesh::Mesh,
};

/// What the reads show of Bob: his row, whether his keys changed, his safety number and whether
/// a change of his devices waits for the user.
async fn shown_of_bob(handle: &Handle) -> (String, bool, String, usize) {
    let page = in_time(handle.contact_list(None, ContactListPageSize::default()));
    let page = page.await.unwrap();
    let [row] = page.rows() else {
        panic!("Bob is the one contact");
    };
    let trust = in_time(handle.contact_trust(&bob_id())).await.unwrap();
    let number = in_time(handle.contact_safety_number(&bob_id())).await;
    let changes = in_time(handle.contact_device_changes(bob_id())).await;
    (
        format!("{} {:?}", row.name(), row.trust()),
        trust.changed(),
        number.unwrap().digits().to_owned(),
        changes.unwrap().len(),
    )
}

/// The card of Bob at two nodes; the second one is asked for his records.
fn card_of_two_nodes() -> ContactCard {
    ContactCard::new(&bob_id(), &[ADDRESS_ONE, ADDRESS_TWO].map(str::to_owned)).unwrap()
}

/// The records of `bob` with the post-quantum key of another account, signed by his identity key.
fn changed(bob: &Peer) -> Served {
    bob.served_with_pq_key_of(&Peer::new(mothers::provisioning_c()))
}

/// A document whose keys do not name the account of the card is refused before the contact rules
/// see it, so this confirm leaves no mark.
#[tokio::test]
async fn a_held_confirm_at_a_node_with_other_keys_shows_the_same_state_beside_it_and_after_it() {
    Box::pin(within(async {
        let (home, mesh, bob) = (home_with_bob(), Mesh::default(), bob());
        let forged = changed(&bob);
        mesh.serve_records(
            *bob.account_id().as_bytes(),
            forged.identity_doc,
            forged.device_list,
        );
        let holds = Holds::of(Held::DirectoryDialsTo(ADDRESS_TWO));
        let handle = handle_over(&home, &mesh, &holds).await;
        let before = shown_of_bob(&handle).await;
        let card = card_of_two_nodes();
        holds.hold();
        let _open = OpensAtTheEnd(&holds.gate);

        let mut confirm = pin!(handle.confirm_senders(&crate::NetworkId::public(), &card));
        until(|| holds.waiting() == 1).await;
        assert_eq!(shown_of_bob(&handle).await, before, "beside the confirm");
        assert!(still_runs(&mut confirm).await);
        holds.gate.open();

        let refused = confirm.await;
        assert!(
            matches!(refused, Err(HandleError::Sdk(SdkError::PeerRecord(_)))),
            "{refused:?}"
        );
        assert_eq!(shown_of_bob(&handle).await, before, "after the confirm");
    }))
    .await;
}

/// The node serves the document of Bob, and while the send waits for his list it goes over to a
/// new list and to a document with another post-quantum key. The send asks for both again, since
/// it has no session with his device, and that answer proves the change.
#[tokio::test]
async fn a_held_send_to_a_changed_contact_shows_the_state_before_it_and_then_the_mark() {
    Box::pin(within(async {
        let mesh = Mesh::default();
        let account = *bob_id().as_bytes();
        let mut added = None;
        let home = home_with(|profile| {
            keep_own_records(profile);
            let bob = added_as(profile, mothers::provisioning_b(), "Bob");
            let held = profile.contact_crypto(&bob.account_id()).unwrap().unwrap();
            let (doc, list) = (held.identity_doc_bytes(), held.device_list_bytes());
            mesh.serve_records(account, doc.to_vec(), list.to_vec());
            added = Some(bob);
        });
        let bob = added.unwrap();
        let key = DeviceAuthKey::generate_for_tests().unwrap();
        let second = bob.with_second_device(&key.public_key().unwrap(), false);
        let holds = Holds::of(Held::ListOf(account));
        let handle = handle_over(&home, &mesh, &holds).await;
        let public = network(b"public");
        let receiver = handle.publish_inbox(&public, &roles()).await.unwrap();
        let before = shown_of_bob(&handle).await;
        assert_eq!((before.1, before.3), (false, 0));
        let card = card_of_two_nodes();
        holds.hold();
        let _open = OpensAtTheEnd(&holds.gate);

        let text = OutgoingText::new(b"to the changed contact".to_vec()).unwrap();
        let mut send = pin!(handle.send(receiver, &card, &public, text));
        until(|| holds.waiting() == 1).await;
        mesh.serve_records(
            account,
            changed(&bob).identity_doc,
            bob.device_list(2, &second),
        );
        assert_eq!(shown_of_bob(&handle).await, before, "beside the send");
        assert!(still_runs(&mut send).await);
        holds.gate.open();
        let answer = send.await;

        let after = shown_of_bob(&handle).await;
        assert!(after.1, "the mark is there: {answer:?}");
        assert_ne!(after.0, before.0, "and in the row of the list");
        assert_eq!(after.2, before.2, "the number is the one of the held keys");
        assert_eq!(after.3, 1, "with the device of the new list");
    }))
    .await;
}

/// What the reads show of the text to Bob: how often the history holds it, and for how many
/// devices it is meant and has a copy.
async fn shown_of_the_text(handle: &Handle, bob: AccountId, text: &[u8]) -> (usize, u8, usize) {
    let page = in_time(handle.history_page(&bob, None, HistoryPageSize::default()));
    let page = page.await.unwrap();
    let rows: Vec<_> = page
        .messages()
        .iter()
        .filter(|message| message.text() == text)
        .map(HistoryMessage::id)
        .collect();
    let delivery = in_time(handle.delivery_of_rows(rows.clone())).await;
    let delivery = delivery.unwrap().remove(0).unwrap();
    let RowDelivery::Copies { devices, copies } = delivery else {
        panic!("the row is known: {delivery:?}");
    };
    (rows.len(), devices, copies.len())
}

#[tokio::test]
async fn a_send_held_at_the_second_device_shows_one_text_two_devices_and_one_copy() {
    const TEXT: &[u8] = b"to both devices";
    Box::pin(within(async {
        let (conversation, holds) = (Conversation::new(), Holds::of(Held::BundleOf(2)));
        let handle = conversation.handle(&holds).await;
        let (public, bob) = (network(b"public"), conversation.bob);
        let account = AccountId::from_crypto(bob);
        let receiver = handle.publish_inbox(&public, &roles()).await.unwrap();
        holds.hold();
        let _open = OpensAtTheEnd(&holds.gate);
        let text = OutgoingText::new(TEXT.to_vec()).unwrap();
        let mut send = pin!(handle.send(receiver, &card_of(&bob), &public, text));
        until(|| holds.waiting() == 1).await;

        let beside = shown_of_the_text(&handle, account, TEXT).await;
        assert!(still_runs(&mut send).await);
        holds.gate.open();
        send.await.unwrap();

        assert_eq!(beside, (1, 2, 1));
        assert_eq!(shown_of_the_text(&handle, account, TEXT).await, (1, 2, 2));
    }))
    .await;
}

#[tokio::test]
async fn a_removal_the_recheck_finds_beside_a_held_poll_is_read_before_the_poll_ends() {
    within(async {
        let (removal, script, monotonic) =
            (removal(), Script::new(), ManualMonotonicClock::stopped());
        let (handle, receiver) = removal.running(&script, &monotonic).await;
        assert_eq!(handle.own_device_notices().await.unwrap().len(), 0);
        script.hold_fetches();
        let _open = OpensAtTheEnd(&script.fetch_gate);
        let mut poll = pin!(handle.poll(receiver));
        until(|| Script::count(&script.fetches) == 1).await;
        let mut wake = handle.own_device_notice_wake();
        assert_eq!(wake.next().await, Some(()), "a new wake is ready at once");

        monotonic.advance(PAST_EVERY_INTERVAL);
        wake.next().await.unwrap();
        let changes = in_time(handle.own_device_notices()).await.unwrap();

        let removed = changes
            .iter()
            .flat_map(OwnDeviceChange::notices)
            .any(|stored| stored.notice().kind() == OwnDeviceNoticeKind::ThisDeviceRemoved);
        assert!(removed, "{changes:?}");
        assert!(still_runs(&mut poll).await, "the poll is still at its read");
        handle.close().await.unwrap();
        assert!(matches!(poll.await, Err(HandleError::Closed)));
    })
    .await;
}

// SPDX-License-Identifier: AGPL-3.0-only
//! The names of all contacts through the owned handle, and the signal that a name may have
//! changed. The accounts, their records and their profiles are really signed, and the node is the
//! connector double, which the read must never reach.

use std::time::Duration;

use pigeon_crypto::{clock::Timer as _, handle::name::HandleName, mothers};
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::directory::RecordKind;
use tokio::sync::broadcast::error::TryRecvError;

use super::{
    contact_list::{add, added, added_as, home_with, of, running, serve},
    fixture::{Home, card_of, network, split_roles, within},
    message_requests::requested,
    net::Script,
};
use crate::{
    Profile,
    handle::{
        ContactListPageSize, ContactNameChange, ContactNameChanges, ContactRow, Handle,
        HandleError, LocalContactName, MessageRequestPageSize, OutgoingText,
    },
    linking_code::CheckCode,
    profile::username::AccountHandle,
    test_profile_net::Peer,
};

/// The next change, or `None` when no change comes within a short while.
async fn next_or_quiet(changes: &mut ContactNameChanges) -> Option<ContactNameChange> {
    tokio::select! {
        biased;
        change = changes.next() => Some(change.unwrap()),
        () = TokioTimer.sleep(Duration::from_millis(50)) => None,
    }
}

/// The changes of `handle` after the first answer, which asks for every name.
async fn started(handle: &Handle) -> ContactNameChanges {
    let mut changes = handle.contact_name_changes();
    assert_eq!(changes.next().await, Some(ContactNameChange::Every));
    changes
}

#[tokio::test]
async fn one_read_gives_more_contacts_than_a_page_and_asks_no_node() {
    within(async {
        let home = home_with(|profile| {
            for number in 0..=ContactListPageSize::default().rows() {
                let mut seed = [b'x'; 64];
                seed[..4].copy_from_slice(format!("{number:04}").as_bytes());
                added(profile, &seed);
            }
            added_as(profile, mothers::provisioning_b(), "Bob");
        });
        let (handle, script) = running(&home).await;
        let page = handle
            .contact_list(None, ContactListPageSize::default())
            .await
            .unwrap();
        assert!(page.next_cursor().is_some(), "a page does not hold them");

        let names = handle.contact_names().await.unwrap();

        assert_eq!(names.unreadable(), 0);
        assert_eq!(
            names.rows().len(),
            ContactListPageSize::default().rows() + 2,
            "every contact once"
        );
        let bobs = names.rows().iter().filter(|row| row.name() == "Bob");
        assert_eq!(bobs.count(), 1);
        assert!(
            names
                .rows()
                .is_sorted_by_key(|row| *row.account_id().as_bytes())
        );
        assert_eq!(Script::count(&script.own_connects), 0);
        assert_eq!(Script::count(&script.outbound_connects), 0);
        assert_eq!(Script::count(&script.directory_connects), 0);
        assert_eq!(Script::count(&script.fetches), 0);
    })
    .await;
}

#[tokio::test]
async fn a_contact_with_a_broken_row_is_counted_and_the_others_are_given() {
    within(async {
        let home = home_with(|profile| {
            added_as(profile, mothers::provisioning_b(), "Bob");
            let contact = added_as(profile, mothers::provisioning_c(), "Cid");
            profile.damage_contact_record_for_tests(&contact.account_id());
            let correspondent = added_as(profile, mothers::provisioning_d(), "Dee");
            profile.damage_correspondent_record_for_tests(&correspondent.account_id());
        });
        let (handle, _script) = running(&home).await;

        let names = handle.contact_names().await.unwrap();

        assert_eq!(names.unreadable(), 2);
        let shown: Vec<String> = names
            .into_rows()
            .iter()
            .map(|row| row.name().to_owned())
            .collect();
        assert_eq!(shown, ["Bob"]);
    })
    .await;
}

#[tokio::test]
async fn a_closed_handle_gives_no_names_and_ends_the_changes() {
    within(async {
        let home = Home::new();
        let (handle, _script) = running(&home).await;
        let mut changes = started(&handle).await;
        handle.close().await.unwrap();

        let names = handle.contact_names().await;

        assert!(matches!(names, Err(HandleError::Closed)));
        assert_eq!(changes.next().await, None);
    })
    .await;
}

#[tokio::test]
async fn a_new_contact_is_told() {
    within(async {
        let home = Home::new();
        let (handle, script) = running(&home).await;
        let mut changes = started(&handle).await;
        assert_eq!(next_or_quiet(&mut changes).await, None);

        let bob = add(&handle, &script, mothers::provisioning_b()).await;

        assert_eq!(
            next_or_quiet(&mut changes).await,
            Some(ContactNameChange::Of(of(&bob)))
        );
    })
    .await;
}

#[test]
fn a_stranger_that_becomes_a_correspondent_with_no_node_asked_is_told_once() {
    home_with(|profile| {
        let bob = Peer::new(mothers::provisioning_b());
        profile
            .accept_contact_crypto(
                &bob.account_id(),
                &bob.identity_doc(),
                &bob.device_list(1, &bob.first_devices()),
            )
            .unwrap();
        let mut told = profile.contact_name_changes();

        profile.add_correspondent(&of(&bob)).unwrap();

        assert_eq!(told.try_recv(), Ok(of(&bob)));
        assert_eq!(told.try_recv(), Err(TryRecvError::Empty));
    });
}

#[tokio::test]
async fn a_name_that_the_user_sets_and_removes_is_told_each_time() {
    within(async {
        let mut bob = None;
        let home = home_with(|profile| {
            bob = Some(of(&added(profile, mothers::provisioning_b())));
        });
        let bob = bob.unwrap();
        let (handle, _script) = running(&home).await;
        let mut changes = started(&handle).await;

        handle
            .set_contact_local_name(&bob, LocalContactName::new("Bobby").unwrap())
            .await
            .unwrap();
        let set = next_or_quiet(&mut changes).await;
        handle.clear_contact_local_name(&bob).await.unwrap();
        let removed = next_or_quiet(&mut changes).await;

        assert_eq!(set, Some(ContactNameChange::Of(bob)));
        assert_eq!(removed, Some(ContactNameChange::Of(bob)));
        assert_eq!(next_or_quiet(&mut changes).await, None);
    })
    .await;
}

#[tokio::test]
async fn a_deleted_contact_is_told() {
    within(async {
        let mut bob = None;
        let home = home_with(|profile| {
            bob = Some(of(&added(profile, mothers::provisioning_b())));
        });
        let bob = bob.unwrap();
        let (handle, _script) = running(&home).await;
        let mut changes = started(&handle).await;

        handle.delete_contact(&bob).await.unwrap();

        assert_eq!(
            next_or_quiet(&mut changes).await,
            Some(ContactNameChange::Of(bob))
        );
        assert!(handle.contact_names().await.unwrap().rows().is_empty());
    })
    .await;
}

#[tokio::test]
async fn a_newer_profile_is_told_and_an_equal_one_is_not() {
    within(async {
        let mut bob = None;
        let home = home_with(|profile| {
            bob = Some(added(profile, mothers::provisioning_b()));
        });
        let bob = bob.unwrap();
        let (handle, script) = running(&home).await;
        serve(
            &script,
            &bob,
            RecordKind::Profile,
            bob.profile(1, "Bob", ""),
        );
        let mut changes = started(&handle).await;
        let card = card_of(&bob.account_id());

        handle
            .fetch_contact_profile(&crate::NetworkId::public(), &card)
            .await
            .unwrap();
        let newer = next_or_quiet(&mut changes).await;
        handle
            .fetch_contact_profile(&crate::NetworkId::public(), &card)
            .await
            .unwrap();
        let equal = next_or_quiet(&mut changes).await;

        assert_eq!(newer, Some(ContactNameChange::Of(of(&bob))));
        assert_eq!(equal, None);
    })
    .await;
}

#[test]
fn a_changed_contact_record_is_told_and_an_equal_one_and_a_strangers_first_are_not() {
    home_with(|profile| {
        let bob = Peer::new(mothers::provisioning_b());
        let doc = bob.identity_doc();
        let [list, newer] = [1, 2].map(|version| bob.device_list(version, &bob.first_devices()));
        profile
            .add_contact_from_answers(&bob.account_id(), &[(doc.as_slice(), list.as_slice())])
            .unwrap();
        let mut told = profile.contact_name_changes();
        let accept = |list: &[u8]| {
            profile
                .accept_contact_crypto(&bob.account_id(), &doc, list)
                .unwrap();
        };

        accept(&list);
        requested(profile, mothers::provisioning_c(), 1);
        let after_no_change = told.try_recv();
        accept(&newer);
        let after_a_newer_list = told.try_recv();

        assert_eq!(after_no_change, Err(TryRecvError::Empty));
        assert_eq!(after_a_newer_list, Ok(of(&bob)));
        assert_eq!(told.try_recv(), Err(TryRecvError::Empty));
    });
}

/// The account of Bob as the linking carries it over: accepted, with no contact record.
fn carried(profile: &Profile) -> Peer {
    let bob = Peer::new(mothers::provisioning_b());
    profile.add_correspondent(&of(&bob)).unwrap();
    assert!(profile.contact_crypto(&bob.account_id()).unwrap().is_none());
    bob
}

#[test]
fn a_carried_account_is_told_once_when_its_first_message_stores_its_records() {
    home_with(|profile| {
        let bob = carried(profile);
        let (doc, list) = (bob.identity_doc(), bob.device_list(1, &bob.first_devices()));
        let mut told = profile.contact_name_changes();
        // The store of the records that a first message carries.
        let first_message = || {
            profile
                .accept_contact_crypto(&bob.account_id(), &doc, &list)
                .unwrap();
        };

        first_message();
        let first = (told.try_recv(), told.try_recv());
        first_message();
        let again = told.try_recv();

        assert_eq!(first, (Ok(of(&bob)), Err(TryRecvError::Empty)));
        assert_eq!(again, Err(TryRecvError::Empty), "the same records again");
    });
}

#[test]
fn an_account_whose_acceptance_does_not_read_back_is_told_when_its_records_are_stored() {
    home_with(|profile| {
        let bob = carried(profile);
        profile.damage_correspondent_record_for_tests(&bob.account_id());
        let mut told = profile.contact_name_changes();

        profile
            .accept_contact_crypto(
                &bob.account_id(),
                &bob.identity_doc(),
                &bob.device_list(1, &bob.first_devices()),
            )
            .unwrap();

        assert_eq!(told.try_recv(), Ok(of(&bob)));
    });
}

#[tokio::test]
async fn a_carried_account_is_told_once_when_a_send_stores_its_records() {
    within(async {
        let mut bob = None;
        let home = home_with(|profile| bob = Some(carried(profile)));
        let bob = bob.unwrap();
        let (handle, script) = running(&home).await;
        let served = bob.served(1);
        serve(&script, &bob, RecordKind::IdentityDoc, served.identity_doc);
        serve(&script, &bob, RecordKind::DeviceList, served.device_list);
        let public = network(b"public");
        let receiver = handle.publish_inbox(&public, &split_roles()).await.unwrap();
        let mut changes = started(&handle).await;

        let text = OutgoingText::new(b"hello".to_vec()).unwrap();
        let _ends_at_the_bundle = handle
            .send(receiver, &card_of(&bob.account_id()), &public, text)
            .await;

        assert_eq!(
            next_or_quiet(&mut changes).await,
            Some(ContactNameChange::Of(of(&bob)))
        );
        assert_eq!(next_or_quiet(&mut changes).await, None);
    })
    .await;
}

#[tokio::test]
async fn a_send_to_an_account_that_was_never_stored_adds_it_as_a_contact() {
    within(async {
        let bob = Peer::new(mothers::provisioning_b());
        let home = home_with(|profile| {
            assert!(profile.contact_crypto(&bob.account_id()).unwrap().is_none());
            assert!(!profile.is_correspondent_crypto(&bob.account_id()).unwrap());
        });
        let (handle, script) = running(&home).await;
        let served = bob.served(1);
        serve(&script, &bob, RecordKind::IdentityDoc, served.identity_doc);
        serve(&script, &bob, RecordKind::DeviceList, served.device_list);
        let public = network(b"public");
        let receiver = handle.publish_inbox(&public, &split_roles()).await.unwrap();
        assert!(handle.contact_names().await.unwrap().rows().is_empty());

        let text = OutgoingText::new(b"hello".to_vec()).unwrap();
        let _ends_at_the_bundle = handle
            .send(receiver, &card_of(&bob.account_id()), &public, text)
            .await;

        let names = handle.contact_names().await.unwrap();
        let listed: Vec<_> = names.rows().iter().map(ContactRow::account_id).collect();
        assert_eq!(listed, [of(&bob)]);
    })
    .await;
}

#[tokio::test]
async fn a_reader_that_fell_behind_is_told_to_read_every_name_and_then_only_what_is_new() {
    within(async {
        let mut bob = None;
        let home = home_with(|profile| {
            bob = Some(of(&added(profile, mothers::provisioning_b())));
        });
        let bob = bob.unwrap();
        let (handle, _script) = running(&home).await;
        let mut changes = started(&handle).await;

        for number in 0..=64 {
            handle
                .set_contact_local_name(
                    &bob,
                    LocalContactName::new(&format!("Bob {number}")).unwrap(),
                )
                .await
                .unwrap();
        }
        let behind = next_or_quiet(&mut changes).await;
        let caught_up = next_or_quiet(&mut changes).await;
        handle.clear_contact_local_name(&bob).await.unwrap();
        let new = next_or_quiet(&mut changes).await;

        assert_eq!(behind, Some(ContactNameChange::Every));
        assert_eq!(caught_up, None);
        assert_eq!(new, Some(ContactNameChange::Of(bob)));
    })
    .await;
}

#[tokio::test]
async fn a_contact_a_search_result_and_a_message_request_have_the_number_of_the_whole_account_id() {
    within(async {
        let (mut bob, mut cid) = (None, None);
        let home = home_with(|profile| {
            bob = Some(of(&added(profile, mothers::provisioning_b())));
            cid = Some(of(&requested(profile, mothers::provisioning_c(), 1)));
        });
        let bob = bob.unwrap();
        let found = AccountHandle {
            account_id: *bob.as_bytes(),
            name: HandleName::from_canonical(b"bob").unwrap(),
            version: 1,
            published_at: 1_800_000_000,
        };
        let (handle, _script) = running(&home).await;

        let names = handle.contact_names().await.unwrap();
        let requests = handle
            .message_requests(None, MessageRequestPageSize::new(10).unwrap())
            .await
            .unwrap();

        assert_eq!(names.rows()[0].account_number(), CheckCode::of(&bob));
        assert_eq!(found.account_number(), CheckCode::of(&bob));
        assert_eq!(
            requests.rows()[0].account_number(),
            CheckCode::of(&cid.unwrap())
        );
    })
    .await;
}

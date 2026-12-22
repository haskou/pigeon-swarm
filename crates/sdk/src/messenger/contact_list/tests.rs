// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts of the contact list, read by the messenger: a real profile on a `SQLCipher` file,
//! accounts, records and profiles really signed, and a network double that is never asked. A test
//! fails when a damaged record of one contact stops the list, when a failure of the database is
//! read as damage, or when a contact with no profile costs a signature.

use std::sync::Arc;

use pigeon_crypto::{
    account::AccountId, error::RecordError, handle::name::HandleName, mothers, work_count,
};
use pigeon_platform::clock::SystemClock;
use pigeon_store::{
    contacts::SignedRecord,
    error::{ContactError, HistoryError, StoreError},
};

use super::{ContactListing, is_database_failure, listing_of, of_one_contact};
use crate::{
    error::{RecordCause, SdkError, StoreCause},
    messenger::Messenger,
    profile::{ContactTrust, own_observation::tests::Scene},
    test_profile_net::{Peer, ProfileNet},
};

fn scene() -> Scene {
    let scene = Scene::new();
    scene.baseline();
    scene
}

fn listing(scene: &Scene, net: &ProfileNet) -> ContactListing {
    Messenger::new(net.clone(), &scene.profile, Arc::new(SystemClock))
        .unwrap()
        .listed_contacts()
        .unwrap()
}

/// The account of `seed` as a contact the user added, from records it really signed.
fn added(scene: &Scene, seed: &[u8; 64]) -> Peer {
    let peer = Peer::new(seed);
    let (doc, list) = (
        peer.identity_doc(),
        peer.device_list(1, &peer.first_devices()),
    );
    scene
        .profile
        .add_contact_from_answers(&peer.account_id(), &[(doc.as_slice(), list.as_slice())])
        .unwrap();
    peer
}

/// Holds a profile of `name` that `peer` signed, as a fetch that verified it does.
fn hold_profile(scene: &Scene, peer: &Peer, name: &str) {
    let record = SignedRecord::new(1, peer.profile(1, name, "a bio")).unwrap();
    scene
        .profile
        .hold_contact_profile(&peer.account_id(), None, &record)
        .unwrap();
}

fn store(error: StoreError) -> SdkError {
    SdkError::Store(StoreCause(error))
}

fn listed_accounts(listing: &ContactListing) -> Vec<AccountId> {
    listing
        .contacts
        .iter()
        .map(|contact| contact.account_id)
        .collect()
}

/// The name the listing gives for `peer`.
fn name_of(listing: &ContactListing, peer: &Peer) -> Option<String> {
    listing
        .contacts
        .iter()
        .find(|contact| contact.account_id == peer.account_id())
        .expect("the contact is listed")
        .display_name
        .clone()
}

#[test]
fn the_contacts_come_in_the_order_of_the_bytes_of_their_accounts() {
    let (scene, net) = (scene(), ProfileNet::default());
    let mut expected = vec![
        added(&scene, mothers::provisioning_d()).account_id(),
        added(&scene, mothers::provisioning_b()).account_id(),
        added(&scene, mothers::provisioning_c()).account_id(),
    ];
    expected.sort_by_key(|account| *account.as_bytes());

    let listing = listing(&scene, &net);

    assert_eq!(listed_accounts(&listing), expected);
    assert_eq!(listing.unreadable, 0);
}

#[test]
fn a_contact_has_the_name_of_its_held_profile_also_an_empty_one_and_none_without_a_profile() {
    let (scene, net) = (scene(), ProfileNet::default());
    let bob = added(&scene, mothers::provisioning_b());
    let carol = added(&scene, mothers::provisioning_c());
    let dave = added(&scene, mothers::provisioning_d());
    hold_profile(&scene, &bob, "Bob");
    hold_profile(&scene, &dave, "");

    let listing = listing(&scene, &net);

    assert_eq!(name_of(&listing, &bob), Some("Bob".to_owned()));
    assert_eq!(name_of(&listing, &carol), None);
    assert_eq!(name_of(&listing, &dave), Some(String::new()));
}

#[test]
fn a_contact_has_the_trust_state_its_trust_record_stores() {
    let (scene, net) = (scene(), ProfileNet::default());
    let bob = added(&scene, mothers::provisioning_b());
    let carol = added(&scene, mothers::provisioning_c());
    let conflict = *Peer::new(mothers::provisioning_e())
        .account
        .identity_pq()
        .unwrap()
        .public_key()
        .unwrap()
        .as_bytes();
    scene
        .profile
        .set_trust_state_for_tests(&carol.account_id(), true, Some(&conflict), None);

    let listing = listing(&scene, &net);

    let trust_of = |peer: &Peer| {
        let contact = listing
            .contacts
            .iter()
            .find(|contact| contact.account_id == peer.account_id())
            .expect("the contact is listed");
        (contact.trust.verified(), contact.trust.changed())
    };
    assert_eq!(trust_of(&bob), (false, false));
    assert_eq!(trust_of(&carol), (true, true));
}

#[test]
fn the_listing_asks_no_node() {
    let (scene, net) = (scene(), ProfileNet::default());
    let bob = added(&scene, mothers::provisioning_b());
    added(&scene, mothers::provisioning_c());
    hold_profile(&scene, &bob, "Bob");

    let listing = listing(&scene, &net);

    assert_eq!(listing.contacts.len(), 2);
    assert_eq!(net.mesh.asks().len(), 0);
    assert_eq!(net.profile_fetches(), 0);
}

/// The signature checks of one read of the list of `scene`: classical and post-quantum.
fn checks_of_a_listing(scene: &Scene, net: &ProfileNet) -> (u32, u32) {
    work_count::reset();
    let _ = listing(scene, net);
    let work = work_count::take();
    (
        work.classical_signature_checks,
        work.post_quantum_signature_checks,
    )
}

/// The account of `seed` added from the entry of a username lookup that named it `username`.
fn added_by_username(scene: &Scene, seed: &[u8; 64], username: &str) -> Peer {
    let peer = Peer::new(seed);
    let (doc, list) = (
        peer.identity_doc(),
        peer.device_list(1, &peer.first_devices()),
    );
    scene
        .profile
        .add_contact_from_entry_answers(
            &peer.account_id(),
            &[(doc.as_slice(), list.as_slice())],
            &HandleName::normalize(username).unwrap(),
        )
        .unwrap();
    peer
}

/// The username the listing gives for `peer`.
fn username_of(listing: &ContactListing, peer: &Peer) -> Option<String> {
    listing
        .contacts
        .iter()
        .find(|contact| contact.account_id == peer.account_id())
        .expect("the contact is listed")
        .username
        .clone()
}

#[test]
fn a_contact_added_by_username_lists_it_and_a_contact_added_by_card_lists_none() {
    let (scene, net) = (scene(), ProfileNet::default());
    let bob = added_by_username(&scene, mothers::provisioning_b(), "bob.b");
    let carol = added(&scene, mothers::provisioning_c());

    let listing = listing(&scene, &net);

    assert_eq!(username_of(&listing, &bob), Some("bob.b".to_owned()));
    assert_eq!(username_of(&listing, &carol), None);
    assert_eq!(listing.unreadable, 0);
}

#[test]
fn a_contact_whose_stored_username_is_not_canonical_has_no_row_and_is_counted() {
    let (scene, net) = (scene(), ProfileNet::default());
    let bob = added_by_username(&scene, mothers::provisioning_b(), "bob.b");
    let carol = added_by_username(&scene, mothers::provisioning_c(), "carol");
    scene
        .profile
        .plant_contact_username_for_tests(&bob.account_id(), b"Bob");

    let listing = listing(&scene, &net);

    assert_eq!(listed_accounts(&listing), [carol.account_id()]);
    assert_eq!(listing.unreadable, 1);
}

#[test]
fn a_username_costs_no_signature_check_in_the_listing() {
    let (scene, net) = (scene(), ProfileNet::default());
    added_by_username(&scene, mothers::provisioning_b(), "bob.b");
    added(&scene, mothers::provisioning_c());

    assert_eq!(checks_of_a_listing(&scene, &net), (0, 0));
}

#[test]
fn a_contact_with_no_held_profile_costs_no_signature_check() {
    let (scene, net) = (scene(), ProfileNet::default());
    added(&scene, mothers::provisioning_b());
    added(&scene, mothers::provisioning_c());

    assert_eq!(checks_of_a_listing(&scene, &net), (0, 0));
}

#[test]
fn a_contact_with_a_held_profile_costs_the_checks_of_its_two_stored_records_and_of_the_profile() {
    let (scene, net) = (scene(), ProfileNet::default());
    let bob = added(&scene, mothers::provisioning_b());
    added(&scene, mothers::provisioning_c());
    work_count::reset();
    scene
        .profile
        .contact_crypto(&bob.account_id())
        .unwrap()
        .unwrap();
    let contact = work_count::take();
    assert!(contact.classical_signature_checks > 0 && contact.post_quantum_signature_checks > 0);
    hold_profile(&scene, &bob, "Bob");

    let with_one_profile = checks_of_a_listing(&scene, &net);

    assert_eq!(
        with_one_profile,
        (
            contact.classical_signature_checks + 1,
            contact.post_quantum_signature_checks + 1
        ),
        "the two stored records of the one contact with a profile, and the profile"
    );
}

#[test]
fn a_damaged_trust_record_leaves_its_contact_out_and_is_never_read_as_not_verified() {
    let (scene, net) = (scene(), ProfileNet::default());
    let bob = added(&scene, mothers::provisioning_b());
    let carol = added(&scene, mothers::provisioning_c());
    scene
        .profile
        .damage_trust_record_for_tests(&bob.account_id());

    let listing = listing(&scene, &net);

    let listed: Vec<AccountId> = listing
        .contacts
        .iter()
        .map(|contact| contact.account_id)
        .collect();
    assert_eq!(listed, [carol.account_id()]);
    assert_eq!(listing.contacts[0].trust, ContactTrust::default());
    assert_eq!(listing.unreadable, 1);
}

#[test]
fn a_held_profile_that_is_malformed_gives_no_name_and_keeps_the_contact() {
    let (scene, net) = (scene(), ProfileNet::default());
    let bob = added(&scene, mothers::provisioning_b());
    hold_profile(&scene, &bob, "Bob");
    scene
        .profile
        .damage_contact_profile_record_for_tests(&bob.account_id());

    let listing = listing(&scene, &net);

    assert_eq!(listed_accounts(&listing), [bob.account_id()]);
    assert_eq!(name_of(&listing, &bob), None);
    assert_eq!(listing.unreadable, 0);
}

#[test]
fn a_held_profile_that_another_account_signed_gives_no_name_and_keeps_the_contact() {
    let (scene, net) = (scene(), ProfileNet::default());
    let carol = added(&scene, mothers::provisioning_c());
    let forged = Peer::new(mothers::provisioning_e()).profile_signed_for(&carol.account_id(), 1);
    scene
        .profile
        .hold_contact_profile(
            &carol.account_id(),
            None,
            &SignedRecord::new(1, forged).unwrap(),
        )
        .unwrap();

    let listing = listing(&scene, &net);

    assert_eq!(listed_accounts(&listing), [carol.account_id()]);
    assert_eq!(name_of(&listing, &carol), None);
    assert_eq!(listing.unreadable, 0);
}

#[test]
fn a_contact_record_that_no_longer_verifies_gives_no_name_and_keeps_the_contact() {
    let (scene, net) = (scene(), ProfileNet::default());
    let dave = added(&scene, mothers::provisioning_d());
    hold_profile(&scene, &dave, "Dave");
    scene
        .profile
        .break_stored_list_signature_for_tests(&dave.account_id());
    assert!(matches!(
        scene.profile.contact_crypto(&dave.account_id()),
        Err(SdkError::PeerRecord(_))
    ));

    let listing = listing(&scene, &net);

    assert_eq!(listed_accounts(&listing), [dave.account_id()]);
    assert_eq!(name_of(&listing, &dave), None);
    assert_eq!(listing.unreadable, 0);
}

#[test]
fn only_a_store_error_outside_the_contact_records_is_a_failure_of_the_database() {
    for failure in [
        StoreError::BackendFault(None),
        StoreError::BackendFault(Some(10)),
        StoreError::RecordAuthentication,
        StoreError::ContainerAuthentication,
        StoreError::History(HistoryError::HistoryDamaged),
    ] {
        assert!(is_database_failure(&store(failure)), "{failure:?}");
    }
    for damage in [
        ContactError::TrustMalformed,
        ContactError::ContactMalformed,
        ContactError::ContactProfileMalformed,
        ContactError::CorrespondentMalformed,
    ] {
        assert!(
            !is_database_failure(&store(StoreError::Contact(damage))),
            "{damage:?}"
        );
    }
    for not_the_store in [
        SdkError::PeerRecord(RecordCause(RecordError::InvalidSignature)),
        SdkError::ProfileNotAContact,
    ] {
        assert!(!is_database_failure(&not_the_store), "{not_the_store:?}");
    }
}

#[test]
fn a_read_of_one_contact_gives_its_value_nothing_for_damage_and_the_error_of_the_database() {
    let failure = store(StoreError::BackendFault(None));

    assert_eq!(of_one_contact(Ok(7)), Ok(Some(7)));
    assert_eq!(
        of_one_contact::<u8>(Err(store(StoreError::Contact(
            ContactError::TrustMalformed
        )))),
        Ok(None)
    );
    assert_eq!(
        of_one_contact::<u8>(Err(SdkError::PeerRecord(RecordCause(
            RecordError::InvalidSignature
        )))),
        Ok(None)
    );
    assert_eq!(of_one_contact::<u8>(Err(failure.clone())), Err(failure));
}

/// Two accounts of the test mothers, ascending by their bytes, as the enumeration gives them.
fn two_accounts() -> Vec<AccountId> {
    let mut accounts = vec![
        *mothers::account_keys_b().unwrap().account_id(),
        *mothers::account_keys_c().unwrap().account_id(),
    ];
    accounts.sort_by_key(|account| *account.as_bytes());
    accounts
}

fn backend_fault() -> SdkError {
    store(StoreError::BackendFault(None))
}

#[test]
fn a_failure_of_the_database_in_the_read_of_a_trust_state_is_the_error_of_the_list() {
    let accounts = two_accounts();
    let second = accounts[1];

    // The first contact reads well: a list that stopped here would be one contact short.
    let listed = listing_of(
        accounts,
        0,
        |account| {
            if *account == second {
                Err(backend_fault())
            } else {
                Ok(ContactTrust::default())
            }
        },
        |_| Ok(None),
        |_| Ok(None),
        |_| Ok(None),
    );

    assert_eq!(listed.err(), Some(backend_fault()));
}

#[test]
fn a_failure_of_the_database_in_the_read_of_a_name_is_the_error_of_the_list() {
    let accounts = two_accounts();
    let second = accounts[1];

    let listed = listing_of(
        accounts,
        0,
        |_| Ok(ContactTrust::default()),
        |account| {
            if *account == second {
                Err(backend_fault())
            } else {
                Ok(Some("a name".to_owned()))
            }
        },
        |_| Ok(None),
        |_| Ok(None),
    );

    assert_eq!(listed.err(), Some(backend_fault()));
}

#[test]
fn a_failure_of_the_database_in_the_read_of_a_local_name_is_the_error_of_the_list() {
    let accounts = two_accounts();
    let second = accounts[1];

    let listed = listing_of(
        accounts,
        0,
        |_| Ok(ContactTrust::default()),
        |_| Ok(None),
        |account| {
            if *account == second {
                Err(backend_fault())
            } else {
                Ok(Some("mum".to_owned()))
            }
        },
        |_| Ok(None),
    );

    assert_eq!(listed.err(), Some(backend_fault()));
}

#[test]
fn a_local_name_that_does_not_read_back_leaves_the_row_with_no_local_name_and_is_not_counted() {
    let accounts = two_accounts();
    let second = accounts[1];

    let listed = listing_of(
        accounts,
        0,
        |_| Ok(ContactTrust::default()),
        |_| Ok(Some("chosen".to_owned())),
        |account| {
            if *account == second {
                Err(store(StoreError::Contact(ContactError::LocalNameMalformed)))
            } else {
                Ok(Some("mum".to_owned()))
            }
        },
        |_| Ok(None),
    )
    .unwrap();

    let local: Vec<Option<&str>> = listed
        .contacts
        .iter()
        .map(|contact| contact.local_name.as_deref())
        .collect();
    assert_eq!(local, [Some("mum"), None]);
    assert_eq!(listed.unreadable, 0);
    assert!(
        listed
            .contacts
            .iter()
            .all(|contact| contact.display_name.as_deref() == Some("chosen"))
    );
}

#[test]
fn the_contacts_that_were_left_out_before_the_reads_stay_in_the_count() {
    let listed = listing_of(
        two_accounts(),
        3,
        |_| Ok(ContactTrust::default()),
        |_| Ok(None),
        |_| Ok(None),
        |_| Ok(None),
    )
    .unwrap();

    assert_eq!(listed.contacts.len(), 2);
    assert_eq!(listed.unreadable, 3);
}

#[test]
fn a_failure_of_the_database_in_the_read_of_a_username_is_the_error_of_the_list() {
    let accounts = two_accounts();
    let second = accounts[1];

    let listed = listing_of(
        accounts,
        0,
        |_| Ok(ContactTrust::default()),
        |_| Ok(None),
        |_| Ok(None),
        |account| {
            if *account == second {
                Err(backend_fault())
            } else {
                Ok(Some("alice".to_owned()))
            }
        },
    );

    assert_eq!(listed.err(), Some(backend_fault()));
}

#[test]
fn a_username_that_does_not_read_back_leaves_the_contact_out_and_counts_it() {
    let accounts = two_accounts();
    let second = accounts[1];

    let listed = listing_of(
        accounts,
        0,
        |_| Ok(ContactTrust::default()),
        |_| Ok(None),
        |_| Ok(None),
        |account| {
            if *account == second {
                Err(store(StoreError::Contact(ContactError::ContactMalformed)))
            } else {
                Ok(Some("alice".to_owned()))
            }
        },
    )
    .unwrap();

    let usernames: Vec<Option<&str>> = listed
        .contacts
        .iter()
        .map(|contact| contact.username.as_deref())
        .collect();
    assert_eq!(usernames, [Some("alice")]);
    assert_eq!(listed.unreadable, 1);
}

#[test]
fn a_contact_held_beside_its_tombstone_is_left_out_and_counted_not_listed_without_a_username() {
    let accounts = two_accounts();
    let second = accounts[1];

    let listed = listing_of(
        accounts,
        0,
        |_| Ok(ContactTrust::default()),
        |_| Ok(None),
        |_| Ok(None),
        |account| {
            if *account == second {
                Err(store(StoreError::Contact(
                    ContactError::ContactTombstoneMalformed,
                )))
            } else {
                Ok(None)
            }
        },
    )
    .unwrap();

    assert_eq!(listed.contacts.len(), 1);
    assert_eq!(listed.unreadable, 1);
}

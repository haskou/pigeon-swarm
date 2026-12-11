// SPDX-License-Identifier: AGPL-3.0-only
//! The contact list through the owned handle: contacts stored in the profile file before the
//! handle starts are read back by the owner thread, sorted by their shown name and page by page.
//! The accounts, their records and their profiles are really signed, the trust states are written
//! by the verify command and by the mark of a refused conflicting record, and the node is the
//! connector double, which the list must never reach.

use pigeon_crypto::{error::RecordError, mothers};
use pigeon_proto::directory::RecordKind;
use pigeon_store::contacts::SignedRecord;

use super::{
    fixture::{Home, card_of, start, within},
    net::Script,
};
use crate::{
    ContactProfileFetch, Profile,
    error::{RecordCause, SdkError},
    handle::{
        ContactListPage, ContactListPageSize, ContactTrustState, Handle, HandleError,
        TypedSafetyNumber,
    },
    identifiers::AccountId,
    test_profile_net::Peer,
    text_display::lowercase_hex,
};

/// Three seeds besides the four of the mothers that are not the owner: a list of seven contacts.
const SEED_F: &[u8; 64] = &[b'1'; 64];
const SEED_G: &[u8; 64] = &[b'2'; 64];
const SEED_H: &[u8; 64] = &[b'3'; 64];

/// A profile file that holds what `plant` stored, and no handle.
fn home_with(plant: impl FnOnce(&Profile)) -> Home {
    let home = Home::new();
    {
        let profile = home.opener()().unwrap();
        plant(&profile);
    }
    home
}

/// The account of `seed` as a contact the user added: its records really signed, stored with its
/// correspondent record in the one transaction of the add.
fn added(profile: &Profile, seed: &[u8; 64]) -> Peer {
    let peer = Peer::new(seed);
    let (doc, list) = (
        peer.identity_doc(),
        peer.device_list(1, &peer.first_devices()),
    );
    profile
        .add_contact_from_answers(&peer.account_id(), &[(doc.as_slice(), list.as_slice())])
        .unwrap();
    peer
}

/// As [`added`], with a profile of `name` that the contact signed held for it.
fn added_as(profile: &Profile, seed: &[u8; 64], name: &str) -> Peer {
    let peer = added(profile, seed);
    hold_profile(profile, &peer, peer.profile(1, name, ""));
    peer
}

/// Holds `bytes` as the profile of `peer`, as a fetch that verified them does.
fn hold_profile(profile: &Profile, peer: &Peer, bytes: Vec<u8>) {
    let record = SignedRecord::new(1, bytes).unwrap();
    profile
        .hold_contact_profile(&peer.account_id(), None, &record)
        .unwrap();
}

/// The user verifies `peer` with the safety number both sides compute.
fn verify(profile: &Profile, peer: &Peer) {
    let own = profile.device_account().unwrap();
    let account = of(peer);
    let number = profile.contact_safety_number(&own, &account).unwrap();
    profile
        .verify_contact(&own, &account, number.digits())
        .unwrap();
}

/// A node serves, for the account of `peer`, a document with another post-quantum key that the
/// pinned identity key signed: the profile refuses it and marks the contact changed.
fn change_keys(profile: &Profile, peer: &Peer, other_seed: &[u8; 64]) {
    let served = peer.served_with_pq_key_of(&Peer::new(other_seed));
    let refused = profile.accept_contact_crypto(
        &peer.account_id(),
        &served.identity_doc,
        &served.device_list,
    );
    assert_eq!(
        refused.err(),
        Some(SdkError::PeerRecord(RecordCause(RecordError::WrongAccount)))
    );
}

fn of(peer: &Peer) -> AccountId {
    AccountId::from_crypto(peer.account_id())
}

fn size(rows: usize) -> ContactListPageSize {
    ContactListPageSize::new(rows).unwrap()
}

/// The shown names of a page, in its order.
fn names(page: &ContactListPage) -> Vec<String> {
    page.rows()
        .iter()
        .map(|row| row.name().to_owned())
        .collect()
}

async fn running(home: &Home) -> (Handle, std::sync::Arc<Script>) {
    let script = Script::new();
    (start(home, &script).await, script)
}

/// The directory node the running handle reaches serves `bytes` as the record `kind` of `peer`.
fn serve(script: &Script, peer: &Peer, kind: RecordKind, bytes: Vec<u8>) {
    script.serve_names();
    script
        .names
        .serve(*peer.account_id().as_bytes(), kind, bytes);
}

/// The running handle fetches a profile of `name` that `peer` signed, and holds it.
async fn fetch_name(handle: &Handle, script: &Script, peer: &Peer, version: u64, name: &str) {
    serve(
        script,
        peer,
        RecordKind::Profile,
        peer.profile(version, name, ""),
    );
    let fetched = handle
        .fetch_contact_profile(&card_of(&peer.account_id()))
        .await
        .unwrap();
    assert!(matches!(fetched, ContactProfileFetch::Updated(_)));
}

/// The running handle adds the account of `seed` as a contact, from records its node serves.
async fn add(handle: &Handle, script: &Script, seed: &[u8; 64]) -> Peer {
    let peer = Peer::new(seed);
    let served = peer.served(1);
    serve(script, &peer, RecordKind::IdentityDoc, served.identity_doc);
    serve(script, &peer, RecordKind::DeviceList, served.device_list);
    handle
        .add_contact(&card_of(&peer.account_id()))
        .await
        .unwrap();
    peer
}

/// The user verifies `peer` through the running handle, with the number it computes.
async fn verify_through(handle: &Handle, peer: &Peer) {
    let account = of(peer);
    let number = handle.contact_safety_number(&account).await.unwrap();
    handle
        .verify_contact(
            &account,
            TypedSafetyNumber::new(&number.to_string()).unwrap(),
        )
        .await
        .unwrap();
}

/// Whether a read was refused because the order of the list changed under its cursor.
fn refused_as_changed(read: &Result<ContactListPage, HandleError>) -> bool {
    matches!(read, Err(HandleError::ContactListChanged))
}

/// Every page of the list in pages of `rows`, from the first to the one with no cursor.
async fn walk(handle: &Handle, rows: usize) -> Vec<ContactListPage> {
    let mut pages = Vec::new();
    let mut cursor = None;
    loop {
        let page = handle.contact_list(cursor, size(rows)).await.unwrap();
        cursor = page.next_cursor();
        pages.push(page);
        if cursor.is_none() {
            return pages;
        }
    }
}

#[tokio::test]
async fn a_profile_with_no_contact_lists_an_empty_page_with_no_cursor() {
    within(async {
        let home = Home::new();
        let (handle, _script) = running(&home).await;

        let page = handle.contact_list(None, size(10)).await.unwrap();

        assert!(page.rows().is_empty());
        assert_eq!(page.next_cursor(), None);
        assert_eq!(page.unreadable(), 0);
    })
    .await;
}

#[tokio::test]
async fn one_contact_is_one_row_with_its_name_its_trust_state_and_its_account() {
    within(async {
        let mut bob = None;
        let home = home_with(|profile| {
            bob = Some(added_as(profile, mothers::provisioning_b(), "Bob"));
        });
        let bob = bob.unwrap();
        let (handle, _script) = running(&home).await;

        let page = handle
            .contact_list(None, ContactListPageSize::default())
            .await
            .unwrap();

        assert_eq!(page.rows().len(), 1);
        let row = &page.rows()[0];
        assert_eq!(row.name(), "Bob");
        assert!(row.has_display_name());
        assert_eq!(row.trust(), ContactTrustState::NotVerified);
        assert_eq!(row.account_id(), of(&bob));
        assert_eq!(page.next_cursor(), None);
        assert_eq!(page.unreadable(), 0);
    })
    .await;
}

#[tokio::test]
async fn many_contacts_are_sorted_by_name_and_three_pages_hold_each_of_them_once() {
    within(async {
        // Stored in an order that is neither the one of the names nor the one of the accounts.
        let planted = [
            (mothers::provisioning_b(), "delta"),
            (mothers::provisioning_c(), "Alpha"),
            (mothers::provisioning_d(), "charlie"),
            (mothers::provisioning_e(), "Bravo"),
            (SEED_F, "echo"),
            (SEED_G, "Zulu"),
            (SEED_H, "alpha"),
        ];
        let mut accounts = Vec::new();
        let home = home_with(|profile| {
            for (seed, name) in planted {
                accounts.push((name, of(&added_as(profile, seed, name))));
            }
        });
        let (handle, _script) = running(&home).await;

        let pages = walk(&handle, 3).await;

        let per_page: Vec<Vec<String>> = pages.iter().map(names).collect();
        assert_eq!(
            per_page,
            [
                vec!["Alpha", "alpha", "Bravo"],
                vec!["charlie", "delta", "echo"],
                vec!["Zulu"],
            ],
            "by name without regard to case; the exact name decides between Alpha and alpha"
        );
        let has_a_next_page: Vec<bool> = pages
            .iter()
            .map(|page| page.next_cursor().is_some())
            .collect();
        assert_eq!(has_a_next_page, [true, true, false]);
        // Every row carries the account its name was stored for: none missing, none twice.
        let mut listed: Vec<(String, AccountId)> = pages
            .iter()
            .flat_map(ContactListPage::rows)
            .map(|row| (row.name().to_owned(), row.account_id()))
            .collect();
        let mut expected: Vec<(String, AccountId)> = accounts
            .into_iter()
            .map(|(name, account)| (name.to_owned(), account))
            .collect();
        listed.sort_by_key(|(_, account)| *account.as_bytes());
        expected.sort_by_key(|(_, account)| *account.as_bytes());
        assert_eq!(listed.len(), 7);
        assert_eq!(listed, expected);
    })
    .await;
}

#[tokio::test]
async fn a_contact_whose_keys_changed_is_listed_as_keys_changed_also_when_it_was_verified() {
    within(async {
        let home = home_with(|profile| {
            let plain = added_as(profile, mothers::provisioning_b(), "a plain");
            let verified = added_as(profile, mothers::provisioning_c(), "b verified");
            let changed = added_as(profile, mothers::provisioning_d(), "c changed");
            let verified_then_changed = added_as(
                profile,
                mothers::provisioning_e(),
                "d verified then changed",
            );
            verify(profile, &verified);
            verify(profile, &verified_then_changed);
            change_keys(profile, &changed, SEED_F);
            change_keys(profile, &verified_then_changed, SEED_G);
            // What the list reads: the mark beside the Verified bit, which an identity change keeps.
            let trust = profile.contact_trust(&of(&verified_then_changed)).unwrap();
            assert!(trust.verified() && trust.changed());
            let _ = plain;
        });
        let (handle, _script) = running(&home).await;

        let page = handle.contact_list(None, size(10)).await.unwrap();

        let states: Vec<(&str, ContactTrustState)> = page
            .rows()
            .iter()
            .map(|row| (row.name(), row.trust()))
            .collect();
        assert_eq!(
            states,
            [
                ("a plain", ContactTrustState::NotVerified),
                ("b verified", ContactTrustState::Verified),
                ("c changed", ContactTrustState::KeysChanged),
                ("d verified then changed", ContactTrustState::KeysChanged),
            ]
        );
    })
    .await;
}

#[tokio::test]
async fn a_contact_with_no_name_is_shown_by_its_account_id_and_sorted_by_it() {
    within(async {
        let mut nameless = Vec::new();
        let home = home_with(|profile| {
            // No profile held, a profile with an empty name, and one whose name is only spaces.
            let never_fetched = added(profile, mothers::provisioning_b());
            let empty = added_as(profile, mothers::provisioning_c(), "");
            let blank = added_as(profile, mothers::provisioning_d(), " \u{3000} ");
            added_as(profile, mothers::provisioning_e(), "zed");
            nameless = vec![of(&never_fetched), of(&empty), of(&blank)];
        });
        let (handle, _script) = running(&home).await;

        let page = handle.contact_list(None, size(10)).await.unwrap();

        let mut fallbacks: Vec<String> = nameless
            .iter()
            .map(|account| lowercase_hex(account.as_bytes()))
            .collect();
        fallbacks.sort();
        let mut expected = fallbacks.clone();
        expected.push("zed".to_owned());
        assert_eq!(names(&page), expected, "hex digits sort before `zed`");
        for row in &page.rows()[..3] {
            assert!(!row.has_display_name());
            assert_eq!(row.name(), lowercase_hex(row.account_id().as_bytes()));
            assert_eq!(row.name().len(), 64);
        }
        assert!(page.rows()[3].has_display_name());
    })
    .await;
}

#[tokio::test]
async fn a_profile_that_another_account_signed_is_never_shown_as_the_name_of_the_contact() {
    within(async {
        let mut victim = None;
        let home = home_with(|profile| {
            let forger = Peer::new(SEED_F);
            let held = added(profile, mothers::provisioning_b());
            hold_profile(
                profile,
                &held,
                forger.profile_signed_for(&held.account_id(), 1),
            );
            victim = Some(held);
        });
        let victim = victim.unwrap();
        let (handle, _script) = running(&home).await;

        let page = handle.contact_list(None, size(10)).await.unwrap();

        assert_eq!(page.rows().len(), 1, "the contact stays listed");
        let row = &page.rows()[0];
        assert!(!row.has_display_name());
        assert_eq!(row.name(), lowercase_hex(victim.account_id().as_bytes()));
        assert_eq!(page.unreadable(), 0);
    })
    .await;
}

#[tokio::test]
async fn a_contact_whose_stored_record_no_longer_verifies_keeps_its_row_and_its_stored_trust_state_and_loses_its_name()
 {
    within(async {
        let mut damaged = None;
        let home = home_with(|profile| {
            let contact = added_as(profile, mothers::provisioning_b(), "Damaged");
            verify(profile, &contact);
            profile.break_stored_list_signature_for_tests(&contact.account_id());
            assert!(matches!(
                profile.contact_crypto(&contact.account_id()),
                Err(SdkError::PeerRecord(_))
            ));
            damaged = Some(contact);
        });
        let damaged = damaged.unwrap();
        let (handle, _script) = running(&home).await;

        let page = handle.contact_list(None, size(10)).await.unwrap();

        assert_eq!(page.rows().len(), 1, "the contact stays listed");
        let row = &page.rows()[0];
        assert!(!row.has_display_name());
        assert_eq!(row.name(), lowercase_hex(damaged.account_id().as_bytes()));
        assert_eq!(
            row.trust(),
            ContactTrustState::Verified,
            "what the trust record stores: the row does not say that the stored keys verify"
        );
        assert_eq!(
            page.unreadable(),
            0,
            "a record that can be read is not counted"
        );
    })
    .await;
}

#[tokio::test]
async fn only_the_contacts_the_user_accepted_are_listed_and_never_the_own_account() {
    within(async {
        let home = home_with(|profile| {
            // A stranger whose first message stored its records is a held contact, but no user
            // action accepted it.
            let stranger = Peer::new(mothers::provisioning_c());
            profile
                .accept_contact_crypto(
                    &stranger.account_id(),
                    &stranger.identity_doc(),
                    &stranger.device_list(1, &stranger.first_devices()),
                )
                .unwrap();
            hold_profile(profile, &stranger, stranger.profile(1, "Stranger", ""));
            // The own account, stored as a contact and accepted as one.
            let own = Peer::new(mothers::provisioning_a());
            assert_eq!(&own.account_id(), profile.account_id());
            profile
                .accept_contact_crypto(
                    &own.account_id(),
                    &own.identity_doc(),
                    &own.device_list(1, &own.first_devices()),
                )
                .unwrap();
            profile.add_correspondent_crypto(&own.account_id()).unwrap();
            hold_profile(profile, &own, own.profile(1, "Myself", ""));
            added_as(profile, mothers::provisioning_b(), "Friend");
        });
        let (handle, _script) = running(&home).await;

        let page = handle.contact_list(None, size(10)).await.unwrap();

        assert_eq!(names(&page), ["Friend"]);
        assert_eq!(page.unreadable(), 0, "left out, not damaged");
    })
    .await;
}

/// The one page of a profile that holds the contacts `Damaged` and `Sound`, after `damage` was
/// done to the first.
async fn page_after(damage: impl FnOnce(&Profile, &Peer)) -> ContactListPage {
    let home = home_with(|profile| {
        let damaged = added_as(profile, mothers::provisioning_b(), "Damaged");
        added_as(profile, mothers::provisioning_c(), "Sound");
        damage(profile, &damaged);
    });
    let (handle, _script) = running(&home).await;
    handle.contact_list(None, size(10)).await.unwrap()
}

#[tokio::test]
async fn a_contact_whose_contact_record_names_no_account_is_left_out_and_counted() {
    within(async {
        let page = page_after(|profile, damaged| {
            profile.damage_contact_record_for_tests(&damaged.account_id());
        })
        .await;

        assert_eq!(names(&page), ["Sound"]);
        assert_eq!(page.unreadable(), 1);
    })
    .await;
}

#[tokio::test]
async fn a_contact_whose_acceptance_record_is_malformed_is_left_out_and_counted() {
    within(async {
        let page = page_after(|profile, damaged| {
            profile.damage_correspondent_record_for_tests(&damaged.account_id());
        })
        .await;

        assert_eq!(names(&page), ["Sound"]);
        assert_eq!(page.unreadable(), 1);
    })
    .await;
}

#[tokio::test]
async fn a_contact_whose_trust_record_is_malformed_is_left_out_and_counted_and_never_shown_as_not_verified()
 {
    within(async {
        let page = page_after(|profile, damaged| {
            profile.damage_trust_record_for_tests(&damaged.account_id());
        })
        .await;

        assert_eq!(names(&page), ["Sound"]);
        assert_eq!(page.unreadable(), 1);
    })
    .await;
}

#[tokio::test]
async fn the_damaged_contact_record_of_a_stranger_is_never_read_so_it_is_neither_listed_nor_counted()
 {
    within(async {
        let home = home_with(|profile| {
            // A stranger whose first message stored its records: held, never accepted.
            let stranger = Peer::new(mothers::provisioning_b());
            profile
                .accept_contact_crypto(
                    &stranger.account_id(),
                    &stranger.identity_doc(),
                    &stranger.device_list(1, &stranger.first_devices()),
                )
                .unwrap();
            profile.damage_contact_record_for_tests(&stranger.account_id());
            added_as(profile, mothers::provisioning_c(), "Sound");
        });
        let (handle, _script) = running(&home).await;

        let page = handle.contact_list(None, size(10)).await.unwrap();

        assert_eq!(names(&page), ["Sound"]);
        assert_eq!(
            page.unreadable(),
            0,
            "the list reads the contacts of accepted correspondents only, never a stranger's"
        );
    })
    .await;
}

#[tokio::test]
async fn every_page_of_a_walk_carries_the_count_of_the_whole_list() {
    within(async {
        let home = home_with(|profile| {
            let damaged = added_as(profile, mothers::provisioning_b(), "Damaged");
            added_as(profile, mothers::provisioning_c(), "Sound");
            added_as(profile, mothers::provisioning_d(), "Whole");
            profile.damage_trust_record_for_tests(&damaged.account_id());
        });
        let (handle, _script) = running(&home).await;

        let pages = walk(&handle, 1).await;

        let counted: Vec<usize> = pages.iter().map(ContactListPage::unreadable).collect();
        assert_eq!(counted, [1, 1]);
    })
    .await;
}

#[tokio::test]
async fn a_page_shows_the_trust_state_of_the_moment_and_not_the_one_of_an_earlier_read() {
    within(async {
        let mut bob = None;
        let home = home_with(|profile| {
            bob = Some(added_as(profile, mothers::provisioning_b(), "Bob"));
        });
        let bob = bob.unwrap();
        let (handle, _script) = running(&home).await;
        let before = handle.contact_list(None, size(10)).await.unwrap();

        verify_through(&handle, &bob).await;
        let after = handle.contact_list(None, size(10)).await.unwrap();

        assert_eq!(before.rows()[0].trust(), ContactTrustState::NotVerified);
        assert_eq!(after.rows()[0].trust(), ContactTrustState::Verified);
    })
    .await;
}

#[tokio::test]
async fn a_trust_state_that_changes_between_two_pages_keeps_the_cursor_and_is_shown_by_the_next_page()
 {
    within(async {
        let mut cid = None;
        let home = home_with(|profile| {
            added_as(profile, mothers::provisioning_b(), "Ann");
            added_as(profile, mothers::provisioning_c(), "Bob");
            cid = Some(added_as(profile, mothers::provisioning_d(), "Cid"));
        });
        let cid = cid.unwrap();
        let (handle, _script) = running(&home).await;
        let first = handle.contact_list(None, size(2)).await.unwrap();

        verify_through(&handle, &cid).await;
        let second = handle
            .contact_list(first.next_cursor(), size(2))
            .await
            .unwrap();

        assert_eq!(names(&first), ["Ann", "Bob"]);
        assert_eq!(names(&second), ["Cid"]);
        assert_eq!(second.rows()[0].trust(), ContactTrustState::Verified);
    })
    .await;
}

#[tokio::test]
async fn a_name_fetched_between_two_pages_that_moves_a_row_refuses_the_old_cursor() {
    within(async {
        // The contact with no name is shown by its account id, which sorts before every letter;
        // under the name it then gets, it is the last row. The old position would skip Bob.
        let mut nameless = None;
        let home = home_with(|profile| {
            nameless = Some(added(profile, mothers::provisioning_b()));
            added_as(profile, mothers::provisioning_c(), "Ann");
            added_as(profile, mothers::provisioning_d(), "Bob");
            added_as(profile, mothers::provisioning_e(), "Cid");
        });
        let nameless = nameless.unwrap();
        let (handle, script) = running(&home).await;
        let first = handle.contact_list(None, size(2)).await.unwrap();
        assert_eq!(first.rows()[1].name(), "Ann");

        fetch_name(&handle, &script, &nameless, 1, "Zed").await;
        let second = handle.contact_list(first.next_cursor(), size(2)).await;

        assert!(refused_as_changed(&second));
    })
    .await;
}

#[tokio::test]
async fn a_walk_from_the_first_page_after_a_refused_cursor_holds_every_contact_once() {
    within(async {
        let mut nameless = None;
        let home = home_with(|profile| {
            nameless = Some(added(profile, mothers::provisioning_b()));
            added_as(profile, mothers::provisioning_c(), "Ann");
            added_as(profile, mothers::provisioning_d(), "Bob");
            added_as(profile, mothers::provisioning_e(), "Cid");
        });
        let nameless = nameless.unwrap();
        let (handle, script) = running(&home).await;
        let first = handle.contact_list(None, size(2)).await.unwrap();
        fetch_name(&handle, &script, &nameless, 1, "Zed").await;
        let refused = handle.contact_list(first.next_cursor(), size(2)).await;
        assert!(refused_as_changed(&refused));

        let pages = walk(&handle, 2).await;

        let listed: Vec<String> = pages.iter().flat_map(names).collect();
        assert_eq!(listed, ["Ann", "Bob", "Cid", "Zed"]);
    })
    .await;
}

#[tokio::test]
async fn a_contact_added_between_two_pages_refuses_the_old_cursor() {
    within(async {
        let home = home_with(|profile| {
            added_as(profile, mothers::provisioning_b(), "Ann");
            added_as(profile, mothers::provisioning_c(), "Bob");
            added_as(profile, mothers::provisioning_d(), "Cid");
        });
        let (handle, script) = running(&home).await;
        let first = handle.contact_list(None, size(2)).await.unwrap();

        // Wherever the row of the new contact is, the old position counts in another order.
        let new = add(&handle, &script, mothers::provisioning_e()).await;
        let second = handle.contact_list(first.next_cursor(), size(2)).await;

        assert!(refused_as_changed(&second));
        let pages = walk(&handle, 2).await;
        let listed: Vec<String> = pages.iter().flat_map(names).collect();
        let mut expected = vec![
            lowercase_hex(new.account_id().as_bytes()),
            "Ann".to_owned(),
            "Bob".to_owned(),
            "Cid".to_owned(),
        ];
        expected.sort_by_key(|name| name.to_lowercase());
        assert_eq!(
            listed, expected,
            "every contact once, the new one among them"
        );
    })
    .await;
}

#[tokio::test]
async fn a_name_fetched_between_two_pages_that_moves_no_row_keeps_the_cursor() {
    within(async {
        let mut cid = None;
        let home = home_with(|profile| {
            added_as(profile, mothers::provisioning_b(), "Ann");
            added_as(profile, mothers::provisioning_c(), "Bob");
            cid = Some(added_as(profile, mothers::provisioning_d(), "Cid"));
        });
        let cid = cid.unwrap();
        let (handle, script) = running(&home).await;
        let first = handle.contact_list(None, size(2)).await.unwrap();

        fetch_name(&handle, &script, &cid, 2, "Cyd").await;
        let second = handle
            .contact_list(first.next_cursor(), size(2))
            .await
            .unwrap();

        assert_eq!(names(&second), ["Cyd"], "the name of the moment");
    })
    .await;
}

#[tokio::test]
async fn a_cursor_of_another_handle_is_refused() {
    within(async {
        let home = home_with(|profile| {
            added_as(profile, mothers::provisioning_b(), "Ann");
            added_as(profile, mothers::provisioning_c(), "Bob");
        });
        let (earlier, _script) = running(&home).await;
        let cursor = earlier
            .contact_list(None, size(1))
            .await
            .unwrap()
            .next_cursor();
        assert!(cursor.is_some());
        earlier.close().await.unwrap();
        let (handle, _script) = running(&home).await;

        let read = handle.contact_list(cursor, size(1)).await;

        assert!(refused_as_changed(&read));
    })
    .await;
}

#[tokio::test]
async fn the_list_reads_the_profile_file_only_and_opens_no_connection() {
    within(async {
        let home = home_with(|profile| {
            added_as(profile, mothers::provisioning_b(), "Bob");
            added(profile, mothers::provisioning_c());
        });
        let (handle, script) = running(&home).await;

        let pages = walk(&handle, 1).await;

        assert_eq!(pages.len(), 2);
        assert_eq!(Script::count(&script.own_connects), 0);
        assert_eq!(Script::count(&script.outbound_connects), 0);
        assert_eq!(Script::count(&script.directory_connects), 0);
        assert_eq!(Script::count(&script.linking_connects), 0);
        assert_eq!(Script::count(&script.fetches), 0);
    })
    .await;
}

#[tokio::test]
async fn the_rows_of_a_page_are_given_out_by_value() {
    within(async {
        let home = home_with(|profile| {
            added_as(profile, mothers::provisioning_b(), "Bob");
        });
        let (handle, _script) = running(&home).await;

        let rows = handle
            .contact_list(None, size(1))
            .await
            .unwrap()
            .into_rows();

        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name(), "Bob");
    })
    .await;
}

#[tokio::test]
async fn a_closed_handle_answers_closed_and_lists_nothing() {
    within(async {
        let home = Home::new();
        let (handle, _script) = running(&home).await;
        handle.close().await.unwrap();

        let listed = handle.contact_list(None, size(10)).await;

        assert!(matches!(listed, Err(HandleError::Closed)));
    })
    .await;
}

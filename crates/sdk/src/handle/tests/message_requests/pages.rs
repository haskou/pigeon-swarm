// SPDX-License-Identifier: AGPL-3.0-only
//! What one page of the message requests reads and counts: a contact or a trust record that does
//! not read back is counted on its own page and keeps its place, a cursor ends with the order it
//! was made at, and a name costs the signatures of its document and its profile and no check of a
//! device key.

use std::sync::Arc;

use pigeon_crypto::{identity_records::device_list::DeviceSet, work_count};
use pigeon_platform::clock::SystemClock;

use super::{cost::longest_list, *};
use crate::{
    handle::{MessageRequestCursor, contact_list::Revisions, conversations::Order},
    messenger::Messenger,
    test_profile_net::ProfileNet,
};

/// Three requests, newest first: the ones first seen at 3, 2 and 1.
fn three(profile: &Profile) -> [Peer; 3] {
    [
        requested(profile, mothers::provisioning_d(), 3),
        requested(profile, mothers::provisioning_c(), 2),
        requested(profile, mothers::provisioning_b(), 1),
    ]
}

/// The rows, the places of the whole list, the rows left out of the page and the damaged heads.
fn counts(page: &MessageRequestPage) -> (usize, usize, usize, usize) {
    (
        page.rows().len(),
        page.total(),
        page.left_out(),
        page.unreadable(),
    )
}

#[tokio::test]
async fn a_damaged_trust_record_on_page_two_is_counted_there_only() {
    within(async {
        let home = home_with(|profile| {
            let [_, _, oldest] = three(profile);
            profile.damage_trust_record_for_tests(&oldest.account_id());
        });
        let (handle, _script) = running(&home).await;

        let pages = walk(&handle, 2).await;

        let counted: Vec<_> = pages.iter().map(counts).collect();
        assert_eq!(counted, [(2, 3, 0, 0), (0, 3, 1, 0)]);
    })
    .await;
}

#[tokio::test]
async fn a_page_with_no_readable_row_still_gives_the_next_cursor() {
    within(async {
        let mut readable = None;
        let home = home_with(|profile| {
            let [newest, middle, oldest] = three(profile);
            profile.damage_request_contact_for_a_test(&newest.account_id());
            profile.damage_trust_record_for_tests(&middle.account_id());
            readable = Some(of(&oldest));
        });
        let (handle, _script) = running(&home).await;

        let pages = walk(&handle, 2).await;

        let counted: Vec<_> = pages.iter().map(counts).collect();
        assert_eq!(counted, [(0, 3, 2, 0), (1, 3, 0, 0)]);
        assert_eq!(accounts(&pages[1]), [readable.unwrap()]);
    })
    .await;
}

#[tokio::test]
async fn a_damaged_head_has_no_place_and_is_counted_on_every_page() {
    within(async {
        let home = home_with(|profile| {
            let [_, middle, _] = three(profile);
            profile.damage_request_head_for_a_test(&middle.account_id());
        });
        let (handle, _script) = running(&home).await;

        let pages = walk(&handle, 1).await;

        let counted: Vec<_> = pages.iter().map(counts).collect();
        assert_eq!(counted, [(1, 2, 0, 1), (1, 2, 0, 1)]);
    })
    .await;
}

fn messenger(profile: &Profile) -> Messenger<'_, ProfileNet> {
    Messenger::new(ProfileNet::default(), profile, Arc::new(SystemClock)).unwrap()
}

/// The page of one row at `cursor`, read as the owner thread reads it.
fn page_of_one(
    messenger: &Messenger<'_, ProfileNet>,
    cursor: Option<MessageRequestCursor>,
    revisions: &mut Revisions<Order>,
) -> Result<MessageRequestPage, HandleError> {
    let start = cursor.map_or(0, MessageRequestCursor::position);
    let listing = messenger.listed_message_requests(start, 1).unwrap();
    MessageRequestPage::of(listing, cursor, size(1), revisions)
}

#[test]
fn a_request_evicted_or_accepted_between_two_pages_refuses_the_cursor() {
    type Change = fn(&Profile, &Peer);
    let changes: [(&str, Change, bool); 4] = [
        ("nothing changed", |_, _| {}, true),
        (
            "accepted",
            |profile, oldest| {
                profile
                    .add_correspondent_crypto(&oldest.account_id())
                    .unwrap();
            },
            false,
        ),
        (
            "evicted by one that arrived",
            |profile, oldest| {
                profile
                    .delete_message_request(&oldest.account_id())
                    .unwrap();
                requested(profile, SEED_F, 4);
            },
            false,
        ),
        (
            "one more arrived",
            |profile, _| {
                requested(profile, SEED_F, 4);
            },
            false,
        ),
    ];
    for (what, change, holds) in changes {
        let home = Home::new();
        let profile = home.opener()().unwrap();
        let [_, middle, oldest] = three(&profile);
        let (messenger, mut revisions) = (messenger(&profile), Revisions::new(7));
        let first = page_of_one(&messenger, None, &mut revisions).unwrap();

        change(&profile, &oldest);
        let second = page_of_one(&messenger, first.next_cursor(), &mut revisions);

        match second {
            Ok(page) => {
                assert!(holds, "{what}");
                assert_eq!(accounts(&page), [of(&middle)]);
            }
            Err(error) => {
                assert!(!holds, "{what}");
                assert!(matches!(error, HandleError::MessageRequestsChanged));
            }
        }
    }
}

#[tokio::test]
async fn a_document_that_does_not_verify_gives_a_row_with_no_name() {
    within(async {
        let mut damaged = None;
        let home = home_with(|profile| {
            requested_as(profile, mothers::provisioning_b(), 1, "Bob");
            let peer = requested_as(profile, mothers::provisioning_c(), 2, "Cid");
            profile.damage_request_doc_signature_for_a_test(&peer.account_id());
            damaged = Some(of(&peer));
        });
        let (handle, _script) = running(&home).await;

        let page = handle.message_requests(None, size(10)).await.unwrap();

        let names: Vec<Option<&str>> = page
            .rows()
            .iter()
            .map(MessageRequestRow::display_name)
            .collect();
        assert_eq!(names, [None, Some("Bob")]);
        assert_eq!(page.rows()[0].account_id(), damaged.unwrap());
        assert_eq!(counts(&page), (2, 2, 0, 0));
    })
    .await;
}

/// The key checks and the signature checks (classical, post-quantum) of a page with one request
/// whose device list is `list_of`, with a held profile when `named`.
fn checks_of_a_page(named: bool, list_of: impl FnOnce(&Peer) -> DeviceSet) -> (u32, u32, u32) {
    let home = Home::new();
    let profile = home.opener()().unwrap();
    let peer = Peer::new(mothers::provisioning_b());
    let list = peer.device_list(1, &list_of(&peer));
    profile
        .accept_contact_crypto(&peer.account_id(), &peer.identity_doc(), &list)
        .unwrap();
    profile
        .write_request_head_for_a_test(&peer.account_id(), 1)
        .unwrap();
    if named {
        hold_profile(&profile, &peer, peer.profile(1, "Bob", ""));
    }
    let messenger = messenger(&profile);
    work_count::reset();
    let page = page_of_one(&messenger, None, &mut Revisions::new(7)).unwrap();
    let work = work_count::take();
    assert_eq!(page.rows()[0].display_name(), named.then_some("Bob"));
    (
        work.canonical_key_checks,
        work.classical_signature_checks,
        work.post_quantum_signature_checks,
    )
}

#[test]
fn a_name_costs_no_device_key_check() {
    let keys: Vec<_> = (0..20).map(|_| mothers::device_auth_public_key()).collect();
    for named in [false, true] {
        let small = checks_of_a_page(named, Peer::first_devices);
        let long = checks_of_a_page(named, |peer| longest_list(peer, &keys));

        assert_eq!(long, small, "a name: {named}");
        let signatures = if named { 2 } else { 0 };
        assert_eq!(
            (long.1, long.2),
            (signatures, signatures),
            "the document and the profile"
        );
    }
    assert_eq!(
        checks_of_a_page(false, Peer::first_devices).0,
        1,
        "the identity key of the document"
    );
}

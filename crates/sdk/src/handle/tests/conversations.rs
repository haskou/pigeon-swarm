// SPDX-License-Identifier: AGPL-3.0-only
//! The list of conversations through the owned handle: rows written to the profile file before
//! the handle starts are listed newest first by the owner thread, page by page, with a preview of
//! the newest message of each. The contacts are really signed and added, the rows are written
//! through the sent-message writer of the profile, and the node is the connector double, which
//! the list must never reach. The rules on values are in `handle/conversations/tests.rs`.

use std::time::Duration;

use pigeon_crypto::mothers;
use pigeon_platform::clock::ManualClock;

use super::{
    contact_list::{added, of, running},
    fixture::{Home, PASSWORD, within},
};
use crate::{
    Profile,
    handle::{
        ContactListPageSize, ConversationListPageSize, ConversationPage, Handle, HandleError,
        HistoryDirection, PreviewLength,
    },
    identifiers::AccountId,
    messenger::{CopyOfRow, RowDelivery},
    new_device_draft::ProfileEnvironment,
    test_profile_net::Peer,
};

const SEED_F: &[u8; 64] = &[b'1'; 64];
const SEED_G: &[u8; 64] = &[b'2'; 64];
const SEED_H: &[u8; 64] = &[b'3'; 64];
const SEED_I: &[u8; 64] = &[b'4'; 64];

/// The seeds of the six contacts of the longer lists.
const SIX: [&[u8; 64]; 6] = [
    mothers::provisioning_b(),
    mothers::provisioning_c(),
    mothers::provisioning_d(),
    mothers::provisioning_e(),
    SEED_F,
    SEED_G,
];

fn size(rows: usize) -> ConversationListPageSize {
    ConversationListPageSize::new(rows).unwrap()
}

/// A profile file that holds what `plant` stored, and no handle. The wall clock of the profile
/// is a manual one that `plant` moves on, so each row is written at a time of its own.
fn home_with(plant: impl FnOnce(&Profile, &ManualClock)) -> Home {
    let home = Home::new();
    let clock = ManualClock::at_unix_secs(1_800_000_000);
    let profile = Profile::open_or_create_in(
        &home.path(),
        PASSWORD,
        mothers::provisioning_a(),
        &ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock()),
    )
    .unwrap();
    plant(&profile, &clock);
    home
}

/// Lets the clock of the profile move on, so the next row is written at a later millisecond.
fn tick(clock: &ManualClock) {
    clock.advance(Duration::from_secs(1));
}

/// The contact of `seed`, added, with one sent message of each of `texts`, oldest first.
fn chat(profile: &Profile, clock: &ManualClock, seed: &[u8; 64], texts: &[&str]) -> Peer {
    let peer = added(profile, seed);
    for text in texts {
        tick(clock);
        assert_eq!(
            profile.record_sent_text(&peer.account_id(), text.as_bytes()),
            None
        );
    }
    peer
}

fn accounts(page: &ConversationPage) -> Vec<AccountId> {
    page.rows()
        .iter()
        .map(super::super::ConversationRow::account_id)
        .collect()
}

fn previews(page: &ConversationPage) -> Vec<String> {
    page.rows()
        .iter()
        .map(|row| String::from_utf8(row.preview().to_vec()).unwrap())
        .collect()
}

async fn first_page(handle: &Handle) -> ConversationPage {
    handle
        .conversations(None, size(16), PreviewLength::default())
        .await
        .unwrap()
}

#[tokio::test]
async fn a_history_with_no_conversation_is_an_empty_page_with_no_cursor() {
    within(async {
        let home = Home::new();
        let (handle, _script) = running(&home).await;

        let page = first_page(&handle).await;

        assert!(page.rows().is_empty());
        assert_eq!(page.next_cursor(), None);
    })
    .await;
}

#[tokio::test]
async fn a_contact_with_no_message_has_no_row() {
    within(async {
        let home = home_with(|profile, _clock| {
            added(profile, SEED_F);
        });
        let (handle, _script) = running(&home).await;

        assert!(first_page(&handle).await.rows().is_empty());
    })
    .await;
}

#[tokio::test]
async fn one_conversation_is_a_row_with_the_contact_the_time_the_direction_and_the_preview() {
    within(async {
        let mut friend = None;
        let home = home_with(|profile, clock| {
            friend = Some(chat(profile, clock, SEED_F, &["first", "hello there"]));
        });
        let account = of(&friend.unwrap());
        let (handle, _script) = running(&home).await;

        let page = first_page(&handle).await;

        let [row] = <[_; 1]>::try_from(page.into_rows()).ok().unwrap();
        assert_eq!(row.account_id(), account);
        assert_eq!(row.preview(), b"hello there");
        assert!(!row.preview_is_cut());
        assert_eq!(row.direction(), HistoryDirection::Sent);
        assert!(
            row.time_ms() > 1_700_000_000_000,
            "the wall clock of the profile in milliseconds"
        );
    })
    .await;
}

#[tokio::test]
async fn the_newest_own_message_carries_its_delivery_and_no_older_message_is_read() {
    within(async {
        let home = home_with(|profile, clock| {
            chat(profile, clock, SEED_F, &["older", "newest"]);
        });
        let (handle, _script) = running(&home).await;

        let page = first_page(&handle).await;

        let delivery = page.rows()[0].delivery().unwrap().as_ref().unwrap();
        let RowDelivery::Copies { devices, copies } = delivery else {
            panic!("the newest row answers: {delivery:?}");
        };
        assert_eq!(
            copies.len(),
            1,
            "one device; its copy has no record, so it ended and was pruned"
        );
        assert_eq!(*devices, 1, "the send reached one device");
        assert_eq!(copies[0].copy(), CopyOfRow::Gone);
    })
    .await;
}

#[tokio::test]
async fn the_conversations_are_newest_first_and_each_shows_its_own_newest_message() {
    within(async {
        let mut peers = Vec::new();
        let home = home_with(|profile, clock| {
            peers.push(chat(profile, clock, SEED_F, &["f1"]));
            peers.push(chat(profile, clock, SEED_G, &["g1", "g2"]));
            peers.push(chat(profile, clock, SEED_H, &["h1"]));
            tick(clock);
            profile.record_sent_text(&peers[0].account_id(), b"f2 is the newest of all");
        });
        let [f, g, h] = <[AccountId; 3]>::try_from(peers.iter().map(of).collect::<Vec<_>>())
            .ok()
            .unwrap();
        let (handle, _script) = running(&home).await;

        let page = first_page(&handle).await;

        assert_eq!(accounts(&page), [f, h, g]);
        assert_eq!(previews(&page), ["f2 is the newest of all", "h1", "g2"]);
        let times: Vec<u64> = page
            .rows()
            .iter()
            .map(super::super::ConversationRow::time_ms)
            .collect();
        assert!(times.windows(2).all(|pair| pair[0] > pair[1]), "{times:?}");
    })
    .await;
}

#[tokio::test]
async fn three_pages_of_two_cover_six_conversations_once_with_the_cursors_the_pages_gave() {
    within(async {
        let mut peers = Vec::new();
        let home = home_with(|profile, clock| {
            for seed in SIX {
                peers.push(chat(profile, clock, seed, &["hi"]));
            }
        });
        let mut newest_first: Vec<AccountId> = peers.iter().map(of).collect();
        newest_first.reverse();
        let (handle, _script) = running(&home).await;

        let first = handle
            .conversations(None, size(2), PreviewLength::default())
            .await
            .unwrap();
        let second = handle
            .conversations(first.next_cursor(), size(2), PreviewLength::default())
            .await
            .unwrap();
        let third = handle
            .conversations(second.next_cursor(), size(2), PreviewLength::default())
            .await
            .unwrap();

        assert_eq!(accounts(&first), newest_first[0..2]);
        assert_eq!(accounts(&second), newest_first[2..4]);
        assert_eq!(accounts(&third), newest_first[4..6]);
        assert!(first.next_cursor().is_some() && second.next_cursor().is_some());
        assert_ne!(first.next_cursor(), second.next_cursor());
        assert_eq!(third.next_cursor(), None);
        let again = handle
            .conversations(None, size(2), PreviewLength::default())
            .await
            .unwrap();
        assert_eq!(
            again.next_cursor(),
            first.next_cursor(),
            "the same order gives the same cursor"
        );
    })
    .await;
}

#[tokio::test]
async fn a_cursor_of_an_order_that_changed_is_refused_and_the_first_page_reads_the_new_order() {
    within(async {
        let mut peers = Vec::new();
        let home = home_with(|profile, clock| {
            for seed in [SEED_F, SEED_G, SEED_H, SEED_I] {
                peers.push(chat(profile, clock, seed, &["hi"]));
            }
        });
        let (handle, _script) = running(&home).await;
        let first = handle
            .conversations(None, size(2), PreviewLength::default())
            .await
            .unwrap();

        handle.delete_conversation(&of(&peers[3])).await.unwrap();

        let stale = handle
            .conversations(first.next_cursor(), size(2), PreviewLength::default())
            .await;
        assert!(
            matches!(stale, Err(HandleError::ConversationListChanged)),
            "a conversation fewer moved every position"
        );
        let restarted = first_page(&handle).await;
        assert_eq!(restarted.rows().len(), 3);
    })
    .await;
}

#[tokio::test]
async fn a_conversation_whose_contact_does_not_read_back_has_no_row_and_is_counted_on_its_page() {
    within(async {
        let mut kept = None;
        let home = home_with(|profile, clock| {
            let oldest = chat(profile, clock, SEED_F, &["one"]);
            let damaged = chat(profile, clock, SEED_G, &["two"]);
            chat(profile, clock, SEED_H, &["three"]);
            profile.damage_request_contact_for_a_test(&damaged.account_id());
            kept = Some(of(&oldest));
        });
        let (handle, _script) = running(&home).await;
        let page = async |cursor, rows| {
            handle
                .conversations(cursor, size(rows), PreviewLength::default())
                .await
                .unwrap()
        };

        let whole = page(None, 16).await;
        assert_eq!(previews(&whole), ["three", "one"]);
        assert_eq!((whole.left_out(), whole.next_cursor()), (1, None));

        let first = page(None, 1).await;
        let empty = page(first.next_cursor(), 1).await;
        let last = page(empty.next_cursor(), 1).await;
        assert_eq!(
            [&first, &empty, &last].map(|page| (page.rows().len(), page.left_out())),
            [(1, 0), (0, 1), (1, 0)]
        );
        assert!(
            empty.next_cursor().is_some(),
            "an empty page is not the end of the list"
        );
        assert_eq!(accounts(&last), [kept.unwrap()]);
        assert_eq!(last.next_cursor(), None);
    })
    .await;
}

#[tokio::test]
async fn a_cursor_of_another_handle_is_refused() {
    within(async {
        let (one, other) = (
            home_with(|profile, clock| {
                for seed in [SEED_F, SEED_G, SEED_H] {
                    chat(profile, clock, seed, &["hi"]);
                }
            }),
            home_with(|profile, clock| {
                for seed in [SEED_F, SEED_G, SEED_H] {
                    chat(profile, clock, seed, &["hi"]);
                }
            }),
        );
        let (first_handle, _a) = running(&one).await;
        let (second_handle, _b) = running(&other).await;
        let cursor = first_handle
            .conversations(None, size(1), PreviewLength::default())
            .await
            .unwrap()
            .next_cursor();

        let refused = second_handle
            .conversations(cursor, size(1), PreviewLength::default())
            .await;

        assert!(matches!(refused, Err(HandleError::ConversationListChanged)));
    })
    .await;
}

#[tokio::test]
async fn a_deleted_contact_is_gone_from_the_list() {
    within(async {
        let mut peers = Vec::new();
        let home = home_with(|profile, clock| {
            peers.push(chat(profile, clock, SEED_F, &["kept"]));
            peers.push(chat(profile, clock, SEED_G, &["deleted"]));
        });
        let (handle, _script) = running(&home).await;
        assert_eq!(first_page(&handle).await.rows().len(), 2);

        handle.delete_contact(&of(&peers[1])).await.unwrap();

        assert_eq!(accounts(&first_page(&handle).await), [of(&peers[0])]);
    })
    .await;
}

#[tokio::test]
async fn a_deleted_conversation_is_gone_from_the_list_and_its_contact_stays() {
    within(async {
        let mut peers = Vec::new();
        let home = home_with(|profile, clock| {
            peers.push(chat(profile, clock, SEED_F, &["kept"]));
            peers.push(chat(profile, clock, SEED_G, &["deleted"]));
        });
        let (handle, _script) = running(&home).await;

        handle.delete_conversation(&of(&peers[1])).await.unwrap();

        assert_eq!(accounts(&first_page(&handle).await), [of(&peers[0])]);
        let contacts = handle
            .contact_list(None, ContactListPageSize::default())
            .await
            .unwrap();
        assert_eq!(contacts.rows().len(), 2, "both contacts are still listed");
    })
    .await;
}

/// The account of `seed` as a request: the contact a first message made and its head, with a
/// message the user sent to it in the history.
fn requested(profile: &Profile, seed: &[u8; 64]) -> Peer {
    let peer = Peer::new(seed);
    let (doc, list) = (
        peer.identity_doc(),
        peer.device_list(1, &peer.first_devices()),
    );
    profile
        .accept_contact_crypto(&peer.account_id(), &doc, &list)
        .unwrap();
    profile
        .write_request_head_for_a_test(&peer.account_id(), 1_800_000_000)
        .unwrap();
    assert_eq!(
        profile.record_sent_text(&peer.account_id(), b"to a stranger"),
        None
    );
    peer
}

#[tokio::test]
async fn an_open_message_request_is_not_listed_and_is_listed_once_it_is_accepted() {
    within(async {
        let mut stranger = None;
        let home = home_with(|profile, clock| {
            chat(profile, clock, SEED_F, &["friend"]);
            tick(clock);
            stranger = Some(requested(profile, SEED_G));
        });
        let stranger = stranger.unwrap();
        let (handle, _script) = running(&home).await;
        assert_eq!(
            previews(&first_page(&handle).await),
            ["friend"],
            "the request is not in the list"
        );
        handle.close().await.unwrap();

        home.reopened()
            .await
            .add_correspondent_crypto(&stranger.account_id())
            .unwrap();
        let (handle, _script) = running(&home).await;

        let page = first_page(&handle).await;
        assert_eq!(previews(&page), ["to a stranger", "friend"]);
        assert_eq!(page.rows()[0].account_id(), of(&stranger));
    })
    .await;
}

#[tokio::test]
async fn a_long_text_is_cut_to_the_preview_length_and_says_so() {
    within(async {
        let long = "x".repeat(300);
        let home = home_with(|profile, clock| {
            chat(profile, clock, SEED_F, &[long.as_str()]);
        });
        let (handle, _script) = running(&home).await;

        let default = first_page(&handle).await;
        let short = handle
            .conversations(None, size(1), PreviewLength::new(16).unwrap())
            .await
            .unwrap();

        assert_eq!(default.rows()[0].preview(), "x".repeat(256).as_bytes());
        assert!(default.rows()[0].preview_is_cut());
        assert_eq!(short.rows()[0].preview(), "x".repeat(16).as_bytes());
        assert!(short.rows()[0].preview_is_cut());
    })
    .await;
}

#[tokio::test]
async fn a_text_of_exactly_the_preview_length_is_not_cut_and_one_byte_more_is() {
    within(async {
        let exact = "y".repeat(16);
        let more = "z".repeat(17);
        let home = home_with(|profile, clock| {
            chat(profile, clock, SEED_F, &[exact.as_str()]);
            chat(profile, clock, SEED_G, &[more.as_str()]);
        });
        let (handle, _script) = running(&home).await;

        let page = handle
            .conversations(None, size(10), PreviewLength::new(16).unwrap())
            .await
            .unwrap();

        let [more_row, exact_row] = <[_; 2]>::try_from(page.into_rows()).ok().unwrap();
        assert!(!exact_row.preview_is_cut());
        assert_eq!(exact_row.preview(), exact.as_bytes());
        assert!(more_row.preview_is_cut());
        assert_eq!(more_row.preview(), "z".repeat(16).as_bytes());
    })
    .await;
}

#[tokio::test]
async fn a_character_of_four_bytes_at_the_limit_is_left_out_whole() {
    within(async {
        let text = format!("{}\u{1F600}", "a".repeat(15));
        let home = home_with(|profile, clock| {
            chat(profile, clock, SEED_F, &[text.as_str()]);
        });
        let (handle, _script) = running(&home).await;

        let page = handle
            .conversations(None, size(1), PreviewLength::new(16).unwrap())
            .await
            .unwrap();

        assert_eq!(page.rows()[0].preview(), "a".repeat(15).as_bytes());
        assert!(page.rows()[0].preview_is_cut());
        assert_eq!(
            page.into_rows().remove(0).into_preview().as_slice(),
            "a".repeat(15).as_bytes()
        );
    })
    .await;
}

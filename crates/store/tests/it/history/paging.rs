// SPDX-License-Identifier: AGPL-3.0-only
//! The page read over real rows: empty, one page, a page that does not move when
//! a message is written, a reopened profile, a conversation larger than a page
//! and a conversation that never shows another's messages, and the index a sent
//! message is given. The cursor and size
//! rules are cases of the pure unit tests in `history/window.rs`.

use pigeon_core::history::settings::HistorySettings;
use pigeon_store::history::{self, Direction, MAX_PAGE_ROWS};

use super::support::{account_a, account_b, read, send_all, texts};
use crate::shared::Profile;

#[test]
fn a_conversation_with_no_message_is_an_empty_page_with_no_cursor() {
    let profile = Profile::new();

    let page = read(&profile.database, &account_a(), None, 50).unwrap();

    assert!(page.messages().is_empty());
    assert_eq!(page.next(), None);
}

#[test]
fn a_page_as_large_as_the_conversation_holds_every_message_newest_first() {
    let profile = Profile::new();
    send_all(&profile.database, &account_a(), &["one", "two", "three"]);

    let page = read(&profile.database, &account_a(), None, 3).unwrap();

    assert_eq!(texts(&page), ["three", "two", "one"]);
    assert_eq!(page.next(), None);
    let times: Vec<u64> = page
        .messages()
        .iter()
        .map(pigeon_store::history::StoredMessage::time_ms)
        .collect();
    assert_eq!(times, [2, 1, 0]);
    assert!(
        page.messages()
            .iter()
            .all(|m| m.direction() == Direction::Sent)
    );
}

#[test]
fn a_message_written_after_a_page_does_not_move_the_older_pages() {
    let profile = Profile::new();
    send_all(&profile.database, &account_a(), &["m0", "m1", "m2"]);
    let first = read(&profile.database, &account_a(), None, 2).unwrap();

    send_all(&profile.database, &account_a(), &["m3"]);

    let second = read(&profile.database, &account_a(), first.next(), 2).unwrap();
    assert_eq!(texts(&second), ["m0"]);
    let newest = read(&profile.database, &account_a(), None, 1).unwrap();
    assert_eq!(texts(&newest), ["m3"]);
}

#[test]
fn the_messages_of_one_account_never_show_in_the_conversation_of_another() {
    let profile = Profile::new();
    send_all(&profile.database, &account_a(), &["for a"]);
    send_all(&profile.database, &account_b(), &["for b 0", "for b 1"]);

    let of_a = read(&profile.database, &account_a(), None, 50).unwrap();
    let of_b = read(&profile.database, &account_b(), None, 50).unwrap();

    assert_eq!(texts(&of_a), ["for a"]);
    assert_eq!(texts(&of_b), ["for b 1", "for b 0"]);
}

#[test]
fn the_history_is_still_there_after_the_profile_is_opened_again() {
    let profile = Profile::new();
    send_all(&profile.database, &account_a(), &["kept", "also kept"]);

    let reopened = profile.second_handle();

    let page = read(&reopened, &account_a(), None, 50).unwrap();
    assert_eq!(texts(&page), ["also kept", "kept"]);
}

#[test]
fn a_conversation_larger_than_a_page_is_read_whole_in_pages_of_the_maximum() {
    let profile = Profile::new();
    let texts_of: Vec<String> = (0..250).map(|n| format!("message {n}")).collect();
    let borrowed: Vec<&str> = texts_of.iter().map(String::as_str).collect();
    send_all(&profile.database, &account_a(), &borrowed);

    let mut seen = Vec::new();
    let mut cursor = None;
    let mut pages = 0;
    loop {
        assert!(pages < borrowed.len(), "the walk has no end");
        pages += 1;
        let page = read(&profile.database, &account_a(), cursor, MAX_PAGE_ROWS).unwrap();
        assert!(page.messages().len() <= MAX_PAGE_ROWS);
        seen.extend(texts(&page));
        cursor = page.next();
        if cursor.is_none() {
            break;
        }
    }

    let expected: Vec<String> = texts_of.iter().rev().cloned().collect();
    assert_eq!(seen, expected);
}

#[test]
fn a_sent_message_is_given_the_index_of_its_row_in_its_own_conversation() {
    let profile = Profile::new();
    let database = &profile.database;
    let (a, b) = (account_a(), account_b());
    let record = |account, text: &str| {
        database
            .transaction(|transaction| {
                history::record_sent(
                    transaction,
                    &HistorySettings::default(),
                    account,
                    0,
                    text.as_bytes(),
                    &pigeon_store::history::SentRow::to_one_device(),
                )
            })
            .unwrap()
    };

    assert_eq!(record(&a, "a0"), 0);
    assert_eq!(record(&a, "a1"), 1);
    assert_eq!(record(&b, "b0"), 0);
    assert_eq!(record(&a, "a2"), 2);

    let sent = |account, index| {
        history::sent_message(database, account, index)
            .unwrap()
            .map(|message| message.text().to_vec())
    };
    assert_eq!(sent(&a, 1), Some(b"a1".to_vec()));
    assert_eq!(sent(&b, 0), Some(b"b0".to_vec()));
    assert_eq!(sent(&b, 1), None, "no such row");
    assert_eq!(sent(&a, 3), None, "no such row");
}

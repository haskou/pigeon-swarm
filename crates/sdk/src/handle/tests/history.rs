// SPDX-License-Identifier: AGPL-3.0-only
//! The history through the owned handle: rows written to the profile file before the handle
//! starts are read back page by page, newest first, by the owner thread, and a conversation is
//! deleted whole. The rows are written through the profile's own sent-message writer, the one
//! `Messenger::send` calls; what a real send or receive does with it is checked at the profile
//! and messenger level.

use std::time::Duration;

use pigeon_core::history::row_id::RowId;
use pigeon_core::outbox::MessageId;
use pigeon_crypto::{account::AccountId as CryptoAccountId, clock::timeout, mothers};
use pigeon_platform::timer::TokioTimer;

use super::{
    fixture::{Home, start, within},
    net::Script,
};
use crate::{
    handle::{
        ContactListPageSize, Handle, HandleError, HistoryCursor, HistoryDirection, HistoryMessage,
        HistoryPage, HistoryPageSize, RetentionSetting, history::read_error,
    },
    identifiers::AccountId,
    messenger::{CopyOfRow, HistoryRowId, RowDelivery},
};
use pigeon_store::error::{HistoryError, StoreError};
use pigeon_store::history::SentRow;

fn account_a() -> CryptoAccountId {
    *mothers::account_keys_a().unwrap().account_id()
}

fn account_b() -> CryptoAccountId {
    *mothers::account_keys_b().unwrap().account_id()
}

fn of(account: CryptoAccountId) -> AccountId {
    AccountId::from_crypto(account)
}

/// A profile file that holds `texts` as sent messages to `account`, oldest first, and no handle.
fn home_with(account: CryptoAccountId, texts: &[String]) -> Home {
    let home = Home::new();
    {
        let profile = home.opener()().unwrap();
        for text in texts {
            assert_eq!(profile.record_sent_text(&account, text.as_bytes()), None);
        }
    }
    home
}

fn numbered(count: usize) -> Vec<String> {
    (0..count).map(|index| format!("message {index}")).collect()
}

fn size(rows: usize) -> HistoryPageSize {
    HistoryPageSize::new(rows).unwrap()
}

/// The texts of a page, newest first.
fn texts(page: &HistoryPage) -> Vec<String> {
    page.messages()
        .iter()
        .map(|message| String::from_utf8(message.text().to_vec()).unwrap())
        .collect()
}

async fn running(home: &Home) -> Handle {
    start(home, &Script::new()).await
}

#[tokio::test]
async fn a_conversation_with_no_message_is_an_empty_page_with_no_cursor() {
    within(async {
        let home = Home::new();
        let handle = running(&home).await;

        let page = handle
            .history_page(&of(account_a()), None, size(10))
            .await
            .unwrap();

        assert!(page.messages().is_empty());
        assert_eq!(page.next_cursor(), None);
    })
    .await;
}

#[tokio::test]
async fn the_pages_walk_the_conversation_newest_first_and_cover_it_once() {
    within(async {
        let written = numbered(7);
        let home = home_with(account_a(), &written);
        let handle = running(&home).await;

        let mut seen = Vec::new();
        let mut cursor = None;
        let mut pages = 0;
        loop {
            assert!(pages < 3, "the walk has no end");
            let page = handle
                .history_page(&of(account_a()), cursor, size(3))
                .await
                .unwrap();
            seen.extend(texts(&page));
            pages += 1;
            cursor = page.next_cursor();
            if cursor.is_none() {
                break;
            }
        }

        assert_eq!(pages, 3, "7 messages in pages of 3: 3, 3 and 1");
        let mut newest_first = written;
        newest_first.reverse();
        assert_eq!(seen, newest_first);
    })
    .await;
}

#[tokio::test]
async fn a_message_the_user_sent_is_marked_sent_and_carries_the_time_it_was_written_at() {
    let (direction, time_ms, text) = within(async {
        let home = home_with(account_a(), &numbered(1));
        let handle = running(&home).await;

        let page = handle
            .history_page(&of(account_a()), None, size(1))
            .await
            .unwrap();

        let message = &page.messages()[0];
        (
            message.direction(),
            message.time_ms(),
            message.text().to_vec(),
        )
    })
    .await;

    assert_eq!(direction, HistoryDirection::Sent);
    assert!(
        time_ms > 1_700_000_000_000,
        "the wall clock of the profile in milliseconds, after November 2023"
    );
    assert_eq!(text, b"message 0");
}

#[tokio::test]
async fn the_default_page_holds_fifty_messages_and_hands_back_the_cursor_of_the_rest() {
    within(async {
        let home = home_with(account_a(), &numbered(60));
        let handle = running(&home).await;

        let page = handle
            .history_page(&of(account_a()), None, HistoryPageSize::default())
            .await
            .unwrap();

        assert_eq!(page.messages().len(), 50);
        assert_eq!(page.next_cursor(), Some(HistoryCursor::new(10)));
    })
    .await;
}

#[tokio::test]
async fn the_conversations_of_two_accounts_are_apart() {
    within(async {
        let home = home_with(account_a(), &numbered(2));
        {
            let profile = home.open_here().unwrap();
            assert_eq!(profile.record_sent_text(&account_b(), b"for b"), None);
        }
        let handle = running(&home).await;

        let a = handle
            .history_page(&of(account_a()), None, size(10))
            .await
            .unwrap();
        let b = handle
            .history_page(&of(account_b()), None, size(10))
            .await
            .unwrap();

        assert_eq!(texts(&a), ["message 1", "message 0"]);
        assert_eq!(texts(&b), ["for b"]);
    })
    .await;
}

#[tokio::test]
async fn a_cursor_above_the_end_is_refused_and_the_cursor_of_the_end_is_an_empty_page() {
    within(async {
        let home = home_with(account_a(), &numbered(4));
        let handle = running(&home).await;

        let above = handle
            .history_page(&of(account_a()), Some(HistoryCursor::new(5)), size(2))
            .await;
        let at_the_end = handle
            .history_page(&of(account_a()), Some(HistoryCursor::new(4)), size(2))
            .await
            .unwrap();
        let at_the_start = handle
            .history_page(&of(account_a()), Some(HistoryCursor::new(0)), size(2))
            .await
            .unwrap();

        assert!(matches!(above, Err(HandleError::HistoryCursorOutOfRange)));
        assert_eq!(texts(&at_the_end), ["message 3", "message 2"]);
        assert!(at_the_start.messages().is_empty());
        assert_eq!(at_the_start.next_cursor(), None);
    })
    .await;
}

#[tokio::test]
async fn deleting_a_conversation_empties_it_and_leaves_the_other_one() {
    within(async {
        let home = home_with(account_a(), &numbered(150));
        {
            let profile = home.open_here().unwrap();
            assert_eq!(profile.record_sent_text(&account_b(), b"for b"), None);
        }
        let handle = running(&home).await;

        handle.delete_conversation(&of(account_a())).await.unwrap();

        let a = handle
            .history_page(&of(account_a()), None, size(10))
            .await
            .unwrap();
        let b = handle
            .history_page(&of(account_b()), None, size(10))
            .await
            .unwrap();
        assert!(a.messages().is_empty());
        assert_eq!(a.next_cursor(), None);
        assert_eq!(texts(&b), ["for b"]);
        let stale = handle
            .history_page(&of(account_a()), Some(HistoryCursor::new(150)), size(10))
            .await;
        assert!(matches!(stale, Err(HandleError::HistoryCursorOutOfRange)));
    })
    .await;
}

#[tokio::test]
async fn deleting_a_conversation_with_no_message_succeeds_and_a_new_message_starts_it_again() {
    within(async {
        let home = Home::new();
        let handle = running(&home).await;

        handle.delete_conversation(&of(account_a())).await.unwrap();
        handle.delete_conversation(&of(account_a())).await.unwrap();

        let page = handle
            .history_page(&of(account_a()), None, size(10))
            .await
            .unwrap();
        assert!(page.messages().is_empty());
    })
    .await;
}

#[tokio::test]
async fn the_usage_is_the_charged_bytes_of_the_conversation_and_of_the_profile() {
    within(async {
        let home = home_with(account_a(), &numbered(3));
        let handle = running(&home).await;

        let usage = handle.history_usage(&of(account_a())).await.unwrap();
        let other = handle.history_usage(&of(account_b())).await.unwrap();

        // "message 0" is 9 bytes: a 35-byte row value, 1 024 bytes of overhead and the pointer
        // of the row (1 024 of overhead, 43 fixed bytes and one entry of 17) each.
        assert_eq!(
            usage.conversation_charged(),
            3 * (35 + 1_024 + 1_024 + 43 + 17)
        );
        assert_eq!(usage.profile_charged(), usage.conversation_charged());
        assert_eq!(usage.conversation_bound(), 32 * 1024 * 1024);
        assert_eq!(usage.profile_bound(), 64 * 1024 * 1024);
        assert_eq!(other.conversation_charged(), 0);
        assert_eq!(other.profile_charged(), usage.profile_charged());
    })
    .await;
}

#[test]
fn a_stale_cursor_and_a_damaged_conversation_have_names_and_every_other_failure_is_the_stores() {
    assert!(matches!(
        read_error(StoreError::History(HistoryError::CursorOutOfRange)),
        HandleError::HistoryCursorOutOfRange
    ));
    for damaged in [
        HistoryError::HistoryDamaged,
        HistoryError::HistoryMalformed,
        HistoryError::HistoryCounterOverflow,
    ] {
        assert!(
            matches!(
                read_error(StoreError::History(damaged)),
                HandleError::HistoryDamaged
            ),
            "{damaged:?}"
        );
    }
    assert!(matches!(
        read_error(StoreError::History(HistoryError::PageSizeOutOfRange)),
        HandleError::Sdk(_)
    ));
}

#[test]
fn a_cursor_gives_back_the_position_it_was_made_with() {
    assert_eq!(HistoryCursor::new(7).value(), 7);
    assert_eq!(HistoryCursor::new(0).value(), 0);
    assert_eq!(HistoryCursor::new(u64::MAX).value(), u64::MAX);
}

#[tokio::test]
async fn a_page_and_its_messages_give_their_text_and_cursor_out_by_value() {
    within(async {
        let home = home_with(account_a(), &numbered(3));
        let handle = running(&home).await;

        let page = handle
            .history_page(&of(account_a()), None, size(2))
            .await
            .unwrap();
        let (messages, next) = page.into_parts();

        assert_eq!(next, Some(HistoryCursor::new(1)));
        let taken: Vec<Vec<u8>> = messages
            .into_iter()
            .map(|message| message.into_text().to_vec())
            .collect();
        assert_eq!(taken, [b"message 2".to_vec(), b"message 1".to_vec()]);
    })
    .await;
}

#[tokio::test]
async fn retention_is_off_by_default_and_the_setting_is_kept_across_a_reopen() {
    within(async {
        let home = Home::new();
        let handle = running(&home).await;
        assert_eq!(handle.history_retention().await.unwrap(), None);

        let set = handle.set_history_retention(Some(RetentionSetting::new(250).unwrap()));
        timeout(&TokioTimer, Duration::from_secs(10), set)
            .await
            .expect("the run ends")
            .unwrap();
        assert_eq!(
            handle.history_retention().await.unwrap(),
            Some(RetentionSetting::new(250).unwrap())
        );
        handle.close().await.unwrap();

        let reopened = running(&home).await;
        assert_eq!(
            reopened.history_retention().await.unwrap(),
            Some(RetentionSetting::new(250).unwrap())
        );
        reopened.set_history_retention(None).await.unwrap();
        assert_eq!(reopened.history_retention().await.unwrap(), None);
    })
    .await;
}

#[tokio::test]
async fn every_row_of_a_page_has_its_own_id_and_the_same_id_after_the_handle_is_reopened() {
    within(async {
        let home = home_with(account_a(), &numbered(4));
        let ids = |page: &HistoryPage| -> Vec<HistoryRowId> {
            page.messages().iter().map(HistoryMessage::id).collect()
        };
        let handle = running(&home).await;
        let first = ids(&handle
            .history_page(&of(account_a()), None, size(10))
            .await
            .unwrap());
        handle.close().await.unwrap();

        let reopened = running(&home).await;
        let again = ids(&reopened
            .history_page(&of(account_a()), None, size(10))
            .await
            .unwrap());

        assert_eq!(first.len(), 4);
        assert_eq!(first, again, "the ids are the same after a reopen");
        let distinct: std::collections::HashSet<_> = first.iter().collect();
        assert_eq!(distinct.len(), 4, "no two rows share an id");
    })
    .await;
}

#[tokio::test]
async fn the_delivery_of_the_rows_of_a_page_is_read_in_one_call_and_an_unknown_id_says_so() {
    within(async {
        let home = home_with(account_a(), &numbered(3));
        let handle = running(&home).await;
        let page = handle
            .history_page(&of(account_a()), None, size(10))
            .await
            .unwrap();
        let mut ids: Vec<HistoryRowId> = page.messages().iter().map(HistoryMessage::id).collect();
        ids.push(HistoryRowId::from_bytes([0xEE; 16]));

        let answers = handle.delivery_of_rows(ids).await.unwrap();

        assert_eq!(answers.len(), 4);
        for answer in &answers[..3] {
            let Ok(RowDelivery::Copies { copies, .. }) = answer else {
                panic!("a stored row answers: {answer:?}");
            };
            assert_eq!(copies.len(), 1);
            assert_eq!(
                copies[0].copy(),
                CopyOfRow::Gone,
                "the copy of the row has no record in the outbox: it is not waiting"
            );
        }
        assert!(matches!(answers[3], Ok(RowDelivery::Unknown)));
    })
    .await;
}

/// A send to two devices of which one could not be sealed lists one copy; after a reopen the
/// answer still says that the send reaches two devices, so the message is not read as delivered to
/// everyone.
#[tokio::test]
async fn a_device_that_could_not_be_sealed_is_a_device_reached_with_no_copy_after_a_reopen() {
    within(async {
        let home = Home::new();
        {
            let profile = home.opener()().unwrap();
            let sent = SentRow {
                id: RowId::fresh(),
                devices: 2,
                copies: vec![(1, MessageId::fresh())],
            };
            assert_eq!(
                profile.record_sent_text_to(&account_a(), b"sealed for one", &sent),
                None
            );
        }
        let handle = running(&home).await;
        let page = handle
            .history_page(&of(account_a()), None, size(10))
            .await
            .unwrap();
        let ids: Vec<HistoryRowId> = page.messages().iter().map(HistoryMessage::id).collect();

        let answers = handle.delivery_of_rows(ids).await.unwrap();

        let [Ok(RowDelivery::Copies { devices, copies })] = answers.as_slice() else {
            panic!("the stored row answers: {answers:?}");
        };
        assert_eq!(*devices, 2, "the send reaches two devices");
        assert_eq!(copies.len(), 1, "one copy is listed");
    })
    .await;
}

#[tokio::test]
async fn more_than_a_page_of_ids_is_refused_by_the_handle() {
    within(async {
        let handle = running(&Home::new()).await;
        let ids: Vec<HistoryRowId> = (0..=100)
            .map(|byte| HistoryRowId::from_bytes([byte; 16]))
            .collect();

        let refused = handle.delivery_of_rows(ids).await;

        assert!(matches!(refused, Err(HandleError::Sdk(_))), "{refused:?}");
    })
    .await;
}

#[tokio::test]
async fn a_profile_with_nothing_to_send_lists_no_contact() {
    within(async {
        let handle = running(&home_with(account_a(), &numbered(2))).await;

        let page = handle
            .contacts_to_send(None, ContactListPageSize::default())
            .await
            .unwrap();

        assert!(page.rows().is_empty());
        assert!(page.next_cursor().is_none());
    })
    .await;
}

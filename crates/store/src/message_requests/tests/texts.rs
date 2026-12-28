// SPDX-License-Identifier: AGPL-3.0-only
//! The texts of a request in a real database: the canonical form of a row, the order, the bound,
//! the flag of a text that was not kept, the removals, the move into the history and the refusal
//! of a correspondent while a text is left.

use pigeon_core::history::charge::{ROW_OVERHEAD, Room, Scope};
use pigeon_core::history::settings::{HistorySettings, HistoryValues};
use pigeon_core::message_requests::{REQUEST_TEXT_BYTES, RequestCap, admit};
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_crypto::device::DeviceId;
use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;

use super::super::texts::HEADER_LEN;
use super::fixtures::{NOW, Stranger, every_request_name, every_row_naming, plant_request};
use crate::contact_removal::delete_contact_in;
use crate::correspondents;
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{HistoryError, MessageRequestError, StoreError};
use crate::history::{self, Direction};
use crate::message_requests::{
    ArrivedText, RequestText, count_in, delete_in, delete_named_in, evict_in, head_in, heads_in,
    keep_text_in, move_texts_in, names, room, texts,
};
use crate::test_fixture::Profile;

const KEY: [u8; 32] = [7; 32];

/// The text that fills a request to its bound next to one of `MAX_TEXT_BYTES` bytes.
const REST: usize = 65_536 - 2 * (1_024 + HEADER_LEN) - MAX_TEXT_BYTES;

fn arrived(text: &[u8], device: u8, time_ms: u64) -> ArrivedText<'_> {
    ArrivedText {
        time_ms,
        device_key_hash: &KEY,
        device_id: DeviceId::new(device).unwrap(),
        text,
    }
}

/// Keeps `text`, of device 1 at the time 5, for the request of `stranger`.
fn keep(database: &Database, stranger: &Stranger, text: &[u8]) -> Result<bool, StoreError> {
    keep_as(database, stranger, &arrived(text, 1, 5))
}

fn keep_as(
    database: &Database,
    stranger: &Stranger,
    arrived: &ArrivedText<'_>,
) -> Result<bool, StoreError> {
    database.transaction(|transaction| keep_text_in(transaction, &stranger.bytes(), arrived))
}

/// The request of `Stranger::new(number)`, first seen at `number`, with no text.
fn requested(database: &Database, number: u8) -> Stranger {
    let stranger = Stranger::new(number);
    plant_request(database, &stranger, u64::from(number), false, &[]);
    stranger
}

/// The texts of the request of `stranger` and the flag of one that was not kept.
fn read(database: &Database, stranger: &Stranger) -> (Vec<Vec<u8>>, bool) {
    let read = texts(database, &stranger.bytes()).unwrap();
    let not_kept = read.not_kept();
    let texts = read
        .into_texts()
        .into_iter()
        .map(|text| text.into_text().to_vec())
        .collect();
    (texts, not_kept)
}

fn move_all(
    transaction: &Transaction<'_>,
    settings: &HistorySettings,
    stranger: &Stranger,
) -> Result<usize, StoreError> {
    move_texts_in(transaction, settings, &stranger.account, |_| Ok(true))
}

/// The texts of the conversation with `stranger`, oldest first, each received at its time.
fn received(database: &Database, stranger: &Stranger) -> Vec<(u64, Vec<u8>)> {
    let page = history::page(database, &stranger.account, None, history::MAX_PAGE_ROWS).unwrap();
    page.messages()
        .iter()
        .rev()
        .inspect(|message| assert_eq!(message.direction(), Direction::Received))
        .map(|message| (message.time_ms(), message.text().to_vec()))
        .collect()
}

/// Whether the bytes of `text` are in the value of any row.
fn is_in_a_row(database: &Database, text: &[u8]) -> bool {
    every_row_naming(database, "")
        .iter()
        .any(|(_, value)| value.windows(text.len()).any(|window| window == text))
}

fn is_request_error<T>(result: Result<T, StoreError>, expected: MessageRequestError) -> bool {
    matches!(result.map(drop), Err(StoreError::MessageRequest(found)) if found == expected)
}

#[test]
fn a_text_is_one_row_with_its_time_its_device_and_its_bytes() {
    let profile = Profile::new();
    let database = &profile.database;
    let stranger = requested(database, 1);

    assert!(
        keep_as(
            database,
            &stranger,
            &arrived(b"hi", 127, 0x0102_0304_0506_0708)
        )
        .unwrap()
    );

    let name = format!(
        "message-request.v1.t.{}.0000000000000000",
        stranger.digits()
    );
    let mut value = vec![1, 1, 2, 3, 4, 5, 6, 7, 8];
    value.extend_from_slice(&KEY);
    value.push(127);
    value.extend_from_slice(b"hi");
    assert_eq!(database.get(&name).unwrap().unwrap().to_vec(), value);
    let texts = texts(database, &stranger.bytes()).unwrap().into_texts();
    let [text] = texts.as_slice() else {
        panic!("one text was kept");
    };
    assert_eq!(text.time_ms(), 0x0102_0304_0506_0708);
    assert_eq!(text.device_key_hash(), &KEY);
    assert_eq!(text.device_id(), DeviceId::new(127).unwrap());
    assert_eq!(text.text(), b"hi");
}

#[test]
fn the_texts_of_two_requests_never_mix_and_come_oldest_first_whatever_their_times() {
    let mut profile = Profile::new();
    let (one, two) = (
        requested(&profile.database, 1),
        requested(&profile.database, 2),
    );
    for (stranger, text, time) in [
        (&one, b"first", 90),
        (&two, b"other", 1),
        (&one, b"third", 10),
        (&one, b"fifth", 50),
    ] {
        assert!(keep_as(&profile.database, stranger, &arrived(text, 1, time)).unwrap());
    }

    profile.restart();

    let texts = |texts: &[&[u8; 5]]| texts.iter().map(|text| text.to_vec()).collect::<Vec<_>>();
    assert_eq!(
        read(&profile.database, &one),
        (texts(&[b"first", b"third", b"fifth"]), false)
    );
    assert_eq!(read(&profile.database, &two), (texts(&[b"other"]), false));
}

#[test]
fn a_row_that_this_store_does_not_write_is_malformed_and_gives_no_text() {
    let sound = arrived(b"hi", 1, 5).encode().unwrap().to_vec();
    let changed = |index: usize, byte: u8| {
        let mut value = sound.clone();
        value[index] = byte;
        value
    };
    let cases = [
        ("no byte", Vec::new()),
        ("another format", changed(0, 2)),
        ("no text", sound[..HEADER_LEN].to_vec()),
        ("a short header", sound[..HEADER_LEN - 1].to_vec()),
        ("device 0", changed(HEADER_LEN - 1, 0)),
        ("device 128", changed(HEADER_LEN - 1, 128)),
        ("a text that is not UTF-8", changed(HEADER_LEN, 0xFF)),
    ];
    let profile = Profile::new();
    let database = &profile.database;
    let stranger = requested(database, 1);
    let name = names::text(&stranger.bytes(), 0);
    let plant = |value: &[u8]| {
        database
            .transaction(|transaction| RawRecords::put(transaction, &name, value))
            .unwrap();
    };
    plant(&sound);
    assert_eq!(read(database, &stranger).0, [b"hi".to_vec()]);

    for (case, value) in cases {
        plant(&value);
        assert!(
            is_request_error(
                texts(database, &stranger.bytes()),
                MessageRequestError::RequestMalformed
            ),
            "{case}"
        );
    }
}

#[test]
fn a_missing_or_strange_index_is_malformed_for_the_read_and_for_the_next_text() {
    let digits = Stranger::new(1).digits();
    for stray in [
        format!("message-request.v1.t.{digits}.0000000000000002"),
        format!("message-request.v1.t.{digits}.000000000000000A"),
        format!("message-request.v1.t.{digits}.1"),
    ] {
        let profile = Profile::new();
        let database = &profile.database;
        let stranger = requested(database, 1);
        assert!(keep(database, &stranger, b"kept").unwrap());
        let value = arrived(b"stray", 1, 5).encode().unwrap();
        database
            .transaction(|transaction| RawRecords::put(transaction, &stray, &value))
            .unwrap();

        let malformed = MessageRequestError::RequestMalformed;
        let read = texts(database, &stranger.bytes());
        assert!(is_request_error(read, malformed), "{stray}");
        let next = keep(database, &stranger, b"next");
        assert!(is_request_error(next, malformed), "{stray}");
    }
}

#[test]
fn a_text_needs_a_request_and_no_generic_writer_can_plant_or_remove_one() {
    let profile = Profile::new();
    let database = &profile.database;
    let nobody = Stranger::new(3);
    let not_a_request = MessageRequestError::NotARequest;
    assert!(is_request_error(
        keep(database, &nobody, b"hi"),
        not_a_request
    ));
    assert!(is_request_error(
        texts(database, &nobody.bytes()),
        not_a_request
    ));
    let name = names::text(&nobody.bytes(), 0);
    assert!(matches!(
        database.put(&name, b"planted"),
        Err(StoreError::ReservedRecordName)
    ));
    assert!(matches!(
        database.delete(&name),
        Err(StoreError::ReservedRecordName)
    ));
}

#[test]
fn a_request_with_no_text_has_none_and_dropped_none_and_no_text_counts_as_a_request() {
    let profile = Profile::new();
    let database = &profile.database;
    let stranger = requested(database, 1);
    assert_eq!(read(database, &stranger), (Vec::new(), false));

    assert!(keep(database, &stranger, b"hi").unwrap());

    assert_eq!(database.transaction(count_in).unwrap(), 1);
    assert_eq!(database.transaction(heads_in).unwrap().len(), 1);
}

#[test]
fn a_text_that_fills_the_request_is_kept_and_one_byte_more_is_not() {
    let profile = Profile::new();
    let database = &profile.database;
    let (fits, over) = (requested(database, 1), requested(database, 2));

    let longest = vec![b'a'; MAX_TEXT_BYTES];
    for stranger in [&fits, &over] {
        assert!(keep(database, stranger, &longest).unwrap());
    }

    assert!(keep(database, &fits, &[b'b'; REST]).unwrap());
    assert!(!keep(database, &over, &[b'b'; REST + 1]).unwrap());

    assert_eq!(
        read(database, &fits),
        (vec![longest.clone(), vec![b'b'; REST]], false)
    );
    assert_eq!(read(database, &over), (vec![longest], true));
}

#[test]
fn at_the_bound_the_new_text_is_the_one_that_is_not_kept_and_the_head_says_so_once() {
    let profile = Profile::new();
    let database = &profile.database;
    let stranger = Stranger::new(1);
    plant_request(database, &stranger, 77, true, &[]);
    let row = ROW_OVERHEAD + HEADER_LEN as u64 + 1;
    let most = REQUEST_TEXT_BYTES / row;
    assert_eq!(most, 61);
    for _ in 0..most {
        assert!(keep(database, &stranger, b"a").unwrap());
    }

    for _ in 0..2 {
        assert!(!keep(database, &stranger, b"z").unwrap());
        let (texts, not_kept) = read(database, &stranger);
        assert!(not_kept);
        assert_eq!(texts, vec![b"a".to_vec(); 61]);
        let head = database
            .transaction(|transaction| head_in(transaction, &stranger.bytes()))
            .unwrap()
            .unwrap();
        assert_eq!((head.first_seen(), head.tombstone_removed()), (77, true));
    }
}

#[test]
fn every_removal_of_a_request_leaves_no_text_in_any_row_and_the_other_request_whole() {
    type Removal = fn(&Transaction<'_>, &Stranger) -> Result<(), StoreError>;
    let removals: [(&str, Removal); 3] = [
        ("the delete of the request", |transaction, gone| {
            delete_in(transaction, &OutboxSettings::default(), &gone.bytes(), NOW)
        }),
        ("the eviction", |transaction, gone| {
            let cap = RequestCap::lowered(2).unwrap();
            let heads = heads_in(transaction)?;
            let newcomer = Stranger::new(9).bytes();
            let Ok(pigeon_core::message_requests::Admission::Evict(token)) =
                admit(cap, &newcomer, 2, &heads)
            else {
                panic!("a profile at its cap evicts");
            };
            assert_eq!(token.victim(), &gone.bytes());
            evict_in(transaction, &OutboxSettings::default(), token, NOW)
        }),
        ("the delete of the contact", |transaction, gone| {
            delete_contact_in(transaction, &OutboxSettings::default(), &gone.account, NOW)
        }),
    ];
    for (removal, remove) in removals {
        let profile = Profile::new();
        let database = &profile.database;
        let (gone, stays) = (requested(database, 1), requested(database, 2));
        for text in [b"one gone", b"two gone"] {
            assert!(keep(database, &gone, text).unwrap());
        }
        assert!(keep(database, &stays, b"stays").unwrap());
        assert!(is_in_a_row(database, b"two gone"));
        let kept = every_row_naming(database, &stays.digits());

        database
            .transaction(|transaction| remove(transaction, &gone))
            .unwrap();

        assert!(!is_in_a_row(database, b"gone"), "{removal}");
        assert!(
            is_request_error(
                texts(database, &gone.bytes()),
                MessageRequestError::NotARequest
            ),
            "{removal}"
        );
        assert_eq!(
            every_row_naming(database, &stays.digits()),
            kept,
            "{removal}"
        );
    }
}

#[test]
fn the_delete_of_many_requests_takes_every_text_also_one_that_does_not_read_back() {
    let profile = Profile::new();
    let database = &profile.database;
    let (sound, damaged) = (requested(database, 1), requested(database, 2));
    assert!(keep(database, &sound, b"gone").unwrap());
    database
        .transaction(|transaction| {
            RawRecords::put(transaction, &names::text(&damaged.bytes(), 7), b"gone")
        })
        .unwrap();
    let named = every_request_name(database);

    let deleted = database
        .transaction(|transaction| {
            delete_named_in(transaction, &OutboxSettings::default(), &named, NOW, || {
                false
            })
        })
        .unwrap();

    assert_eq!((deleted.removed().len(), deleted.unreadable()), (2, 0));
    assert!(!is_in_a_row(database, b"gone"));
}

#[test]
fn an_account_with_a_text_left_never_becomes_a_correspondent() {
    type Add = fn(&Transaction<'_>, &Stranger) -> Result<(), StoreError>;
    let doors: [(&str, Add); 2] = [
        ("add_in", |transaction, stranger| {
            correspondents::add_in(transaction, &stranger.account)
        }),
        ("add_carried_in", |transaction, stranger| {
            correspondents::add_carried_in(transaction, &stranger.bytes())
        }),
    ];
    for (door, add) in doors {
        let profile = Profile::new();
        let database = &profile.database;
        let (waiting, moved) = (requested(database, 1), requested(database, 2));
        for stranger in [&waiting, &moved] {
            assert!(keep(database, stranger, b"hi").unwrap());
        }
        let before = every_row_naming(database, &waiting.digits());

        let refused = database.transaction(|transaction| add(transaction, &waiting));

        assert!(
            is_request_error(refused, MessageRequestError::RequestTextsLeft),
            "{door}"
        );
        assert_eq!(every_row_naming(database, &waiting.digits()), before);
        database
            .transaction(|transaction| {
                move_all(transaction, &HistorySettings::default(), &moved)?;
                add(transaction, &moved)
            })
            .unwrap();
        assert!(correspondents::contains(database, &moved.account).unwrap());
        assert!(is_request_error(
            texts(database, &moved.bytes()),
            MessageRequestError::NotARequest
        ));
    }
}

#[test]
fn the_move_puts_the_texts_in_the_history_once_and_in_order_with_their_times() {
    let profile = Profile::new();
    let database = &profile.database;
    let (moved, other) = (requested(database, 1), requested(database, 2));
    for (text, time) in [(b"one", 90), (b"two", 10), (b"six", 50)] {
        assert!(keep_as(database, &moved, &arrived(text, 1, time)).unwrap());
    }
    assert!(keep(database, &other, b"other").unwrap());
    let settings = HistorySettings::default();

    for _ in 0..2 {
        let dropped = database
            .transaction(|transaction| move_all(transaction, &settings, &moved))
            .unwrap();
        assert_eq!(dropped, 0);
        assert_eq!(
            received(database, &moved),
            [
                (90, b"one".to_vec()),
                (10, b"two".to_vec()),
                (50, b"six".to_vec())
            ]
        );
        assert_eq!(read(database, &moved), (Vec::new(), false));
    }
    let page = history::page(database, &moved.account, None, 100).unwrap();
    let ids: std::collections::BTreeSet<_> = page
        .messages()
        .iter()
        .map(|message| *message.id().as_bytes())
        .collect();
    assert_eq!(ids.len(), 3, "every row has an id of its own");
    assert_eq!(read(database, &other).0, [b"other".to_vec()]);
    assert!(
        received(database, &other).is_empty(),
        "the other account gets no text"
    );
}

#[test]
fn a_text_the_filter_leaves_out_is_counted_removed_and_in_no_row() {
    let profile = Profile::new();
    let database = &profile.database;
    let stranger = requested(database, 1);
    for (text, device) in [(b"kept 1", 1), (b"gone 1", 2), (b"kept 2", 1)] {
        assert!(keep_as(database, &stranger, &arrived(text, device, 5)).unwrap());
    }
    let of_device_one = |text: &RequestText| Ok(text.device_id() == DeviceId::new(1).unwrap());

    let dropped = database
        .transaction(|transaction| {
            move_texts_in(
                transaction,
                &HistorySettings::default(),
                &stranger.account,
                of_device_one,
            )
        })
        .unwrap();

    assert_eq!(dropped, 1);
    assert_eq!(
        received(database, &stranger),
        [(5, b"kept 1".to_vec()), (5, b"kept 2".to_vec())]
    );
    assert!(!is_in_a_row(database, b"gone"));
}

/// The smallest history a profile can be set to: 4 MiB, 1 MiB for each conversation.
fn smallest_history() -> HistorySettings {
    HistorySettings::new(HistoryValues {
        profile_bytes: 4 * 1024 * 1024,
        conversation_bytes: 1024 * 1024,
    })
    .unwrap()
}

/// Fills the conversation with `stranger` until `left` charged bytes are free, with received rows.
fn fill_conversation(database: &Database, stranger: &Stranger, left: u64) {
    let mut free = 1024 * 1024 - left;
    while free > 0 {
        let row = if free > 60_000 { 30_000 } else { free };
        let text = vec![b'x'; usize::try_from(row - ROW_OVERHEAD - history::value_len(0)).unwrap()];
        let filler = requested_text(&text);
        database
            .transaction(|transaction| {
                history::append_request_text_in(
                    transaction,
                    &smallest_history(),
                    &stranger.account,
                    &filler,
                )
            })
            .unwrap();
        free -= row;
    }
}

/// A text of device 1 as the store reads it back.
fn requested_text(text: &[u8]) -> RequestText {
    RequestText::decode(arrived(text, 1, 5).encode().unwrap()).unwrap()
}

#[test]
fn the_room_counts_every_text_and_the_reply_and_the_move_agrees_with_it() {
    let row = |text_len: usize| ROW_OVERHEAD + history::value_len(text_len);
    let reply = row(4) + ROW_OVERHEAD + 43 + 17;
    let texts = row(3) + row(5);
    let settings = smallest_history();
    let full = Room::Full(Scope::Conversation);
    for (left, alone, with_reply) in [
        (texts - 1, full, full),
        (texts, Room::Fits, full),
        (texts + reply - 1, Room::Fits, full),
        (texts + reply, Room::Fits, Room::Fits),
    ] {
        let profile = Profile::new();
        let database = &profile.database;
        let stranger = requested(database, 1);
        fill_conversation(database, &stranger, left);
        for text in [&b"one"[..], b"three"] {
            assert!(keep(database, &stranger, text).unwrap());
        }
        let before = every_row_naming(database, "");
        let asked = |reply| room(database, &settings, &stranger.bytes(), reply).unwrap();

        assert_eq!(asked(None), alone, "{left} bytes left");
        assert_eq!(asked(Some(4)), with_reply, "{left} bytes left");

        let moved = database.transaction(|transaction| move_all(transaction, &settings, &stranger));
        if alone == Room::Fits {
            assert_eq!(moved.unwrap(), 0);
        } else {
            assert!(matches!(
                moved,
                Err(StoreError::History(HistoryError::HistoryFull(
                    Scope::Conversation
                )))
            ));
            assert_eq!(every_row_naming(database, ""), before);
        }
    }
}

#[test]
fn a_full_history_has_room_for_an_acceptance_with_no_text_and_no_reply() {
    let profile = Profile::new();
    let database = &profile.database;
    let stranger = requested(database, 1);
    fill_conversation(database, &stranger, 0);
    let asked = |reply| room(database, &smallest_history(), &stranger.bytes(), reply).unwrap();

    assert_eq!(asked(None), Room::Fits);
    assert_eq!(asked(Some(1)), Room::Full(Scope::Conversation));
}

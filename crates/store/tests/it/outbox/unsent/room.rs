// SPDX-License-Identifier: AGPL-3.0-only
//! The room of the unsent texts: they count against the per-account, the total and the byte cap,
//! alone they take at most half of each, and they never count per device or in the
//! acknowledgement share.

use pigeon_core::history::row_id::RowId;
use pigeon_core::outbox::MAX_QUEUED_VALUE_BYTES;
use pigeon_core::outbox::settings::{CapKind, OutboxSettings};
use pigeon_core::outbox::state::Admission;
use pigeon_proto::mailbox_v1::limits::MAX_BLOB_BYTES;
use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;
use pigeon_store::database::Database;
use pigeon_store::error::{OutboxError, StoreError};
use pigeon_store::outbox::{check_room, check_room_but, reseal_in};

use super::super::support::{
    NOW, SEED_A, SEED_B, SEED_C, account, address, awaiting_first, copy, copy_of_len, enqueue,
    enqueue_admitted, id, keep, key, message_copy, pending_copy, reseal_copy, settings,
};
use super::{few_bytes, row, rows, store};
use crate::shared::Profile;

/// What a stored text adds to its bytes with a network id of one byte.
const HEADER_BYTES: usize = 1 + 16 + 8 + 8 + 1 + 1 + 4;

const fn full(which: CapKind) -> Result<(), StoreError> {
    Err(StoreError::Outbox(OutboxError::OutboxFull(which)))
}

/// Small caps: 32 per account and 64 in total, so unsent texts take 16 and 32.
fn small() -> OutboxSettings {
    settings(|values| {
        values.per_device = 32;
        values.per_account = 32;
        values.total = 64;
    })
}

/// Stores `count` short unsent texts for the account of `seed`.
fn fill(database: &Database, settings: &OutboxSettings, seed: &[u8], count: u8) {
    for number in 0..count {
        let id = row(seed[0], number);
        store(database, settings, &account(seed), id, b"x", None).unwrap();
    }
}

/// One more unsent text for the account of `seed`.
fn one_more(database: &Database, settings: &OutboxSettings, seed: &[u8]) -> Result<(), StoreError> {
    store(
        database,
        settings,
        &account(seed),
        row(seed[0], 200),
        b"x",
        None,
    )
}

/// Stores short unsent texts for the account of `seed` until one is refused, and gives the refusal.
fn fill_until_refused(
    database: &Database,
    settings: &OutboxSettings,
    seed: &[u8],
) -> Result<(), StoreError> {
    (0..=u8::MAX).try_for_each(|number| {
        let id = row(seed[0], number);
        store(database, settings, &account(seed), id, b"x", None)
    })
}

/// Fills `left` bytes under the caps of [`few_bytes`] to the last byte with texts for `seed`.
fn fill_bytes(database: &Database, seed: &[u8], mut left: usize) {
    let mut number = 0;
    while left > 0 {
        let text = MAX_TEXT_BYTES.min(left - HEADER_BYTES);
        store(
            database,
            &few_bytes(),
            &account(seed),
            row(seed[0], number),
            &vec![b'x'; text],
            None,
        )
        .unwrap();
        left -= text + HEADER_BYTES;
        number += 1;
    }
}

#[test]
fn unsent_texts_take_half_of_the_per_account_and_of_the_total_cap_and_not_one_more() {
    let profile = Profile::new();
    let database = &profile.database;
    fill(database, &small(), SEED_A, 16);
    assert_eq!(one_more(database, &small(), SEED_A), full(CapKind::Account));
    fill(database, &small(), SEED_B, 16);
    assert_eq!(one_more(database, &small(), SEED_C), full(CapKind::Total));
    assert_eq!(rows(database, "outbox.u.v1.").len(), 32);
}

#[test]
fn unsent_texts_take_half_of_the_byte_cap_to_the_last_byte() {
    let profile = Profile::new();
    let database = &profile.database;
    fill_bytes(database, SEED_A, 8 * MAX_QUEUED_VALUE_BYTES);
    let stored: usize = rows(database, "outbox.u.v1.")
        .iter()
        .map(|(_, value)| value.len())
        .sum();
    assert_eq!(stored, 8 * MAX_QUEUED_VALUE_BYTES);
    assert_eq!(
        one_more(database, &few_bytes(), SEED_A),
        full(CapKind::Bytes)
    );
}

#[test]
fn queued_pending_and_unsent_rows_share_the_count_caps() {
    let profile = Profile::new();
    let database = &profile.database;
    let device = address(SEED_A, 1, key());
    fill(database, &small(), SEED_A, 10);
    for low in 0..10 {
        enqueue(database, &small(), &device, &copy(id(1, low), NOW)).unwrap();
        let text = pending_copy(id(2, low), NOW, u64::from(low));
        keep(database, &small(), &device, text).unwrap();
    }
    enqueue(database, &small(), &device, &copy(id(1, 20), NOW)).unwrap();
    let last = row(SEED_A[0], 100);
    store(database, &small(), &account(SEED_A), last, b"x", None).unwrap();

    // 11 unsent, 11 queued and 10 kept rows are the 32 of the account.
    assert_eq!(one_more(database, &small(), SEED_A), full(CapKind::Account));
    let other_device = address(SEED_A, 2, key());
    assert_eq!(
        check_room(database, &small(), &other_device, Admission::Control),
        full(CapKind::Account)
    );
    assert_eq!(
        enqueue(database, &small(), &other_device, &copy(id(3, 0), NOW)),
        full(CapKind::Account)
    );
    assert_eq!(
        keep(
            database,
            &small(),
            &other_device,
            pending_copy(id(3, 1), NOW, 50)
        ),
        full(CapKind::Account)
    );

    // The same 32 and 32 more of another account are the 64 of the profile.
    fill(database, &small(), SEED_B, 16);
    let of_b = address(SEED_B, 1, key());
    for low in 0..16 {
        enqueue(database, &small(), &of_b, &copy(id(4, low), NOW)).unwrap();
    }
    let of_c = address(SEED_C, 1, key());
    assert_eq!(one_more(database, &small(), SEED_C), full(CapKind::Total));
    assert_eq!(
        enqueue(database, &small(), &of_c, &copy(id(5, 0), NOW)),
        full(CapKind::Total)
    );
}

#[test]
fn the_unsent_text_that_is_sent_holds_no_place_in_the_check_before_its_send() {
    let profile = Profile::new();
    let database = &profile.database;
    let device = address(SEED_A, 1, key());
    fill(database, &small(), SEED_A, 16);
    for low in 0..16 {
        enqueue(database, &small(), &device, &copy(id(1, low), NOW)).unwrap();
    }
    let other_device = address(SEED_A, 2, key());
    let check = |sent: Option<&RowId>| {
        let admission = Admission::Message;
        check_room_but(database, &small(), &other_device, admission, sent)
    };

    assert_eq!(check(None), full(CapKind::Account));
    assert_eq!(check(Some(&row(9, 9))), full(CapKind::Account));
    check(Some(&row(SEED_A[0], 3))).unwrap();

    // The place it leaves is one, not more.
    super::delete(database, row(SEED_A[0], 4)).unwrap();
    enqueue(database, &small(), &device, &copy(id(1, 16), NOW)).unwrap();
    enqueue(database, &small(), &device, &copy(id(1, 17), NOW)).unwrap_err();
}

#[test]
fn queued_and_unsent_values_share_the_byte_cap() {
    let profile = Profile::new();
    let database = &profile.database;
    let shared_key = key();
    fill_bytes(database, SEED_A, 8 * MAX_QUEUED_VALUE_BYTES);
    let largest = |number: u8| copy_of_len(id(1, number), NOW, MAX_BLOB_BYTES);
    for number in 1..=8 {
        let device = address(SEED_B, number, shared_key);
        enqueue(database, &few_bytes(), &device, &largest(number)).unwrap();
    }
    let ninth = address(SEED_B, 9, shared_key);
    assert_eq!(
        enqueue(database, &few_bytes(), &ninth, &largest(9)),
        full(CapKind::Bytes)
    );

    // With one unsent text less, its room is what the copies left free and no more.
    let of_a = rows(database, "outbox.u.v1.");
    let first = row(SEED_A[0], 0);
    super::delete(database, first).unwrap();
    let used: usize = rows(database, "outbox.")
        .iter()
        .map(|(_, value)| value.len())
        .sum();
    let free = 16 * MAX_QUEUED_VALUE_BYTES - used;
    assert!(free > of_a[0].1.len(), "the copies left some bytes free");
    enqueue(
        database,
        &few_bytes(),
        &ninth,
        &copy_of_len(id(2, 0), NOW, 1),
    )
    .unwrap();
}

#[test]
fn a_replacement_at_the_bound_has_the_room_of_the_text_that_it_replaces() {
    let profile = Profile::new();
    let database = &profile.database;
    fill(database, &small(), SEED_A, 16);
    let (old, new) = (row(SEED_A[0], 3), row(SEED_A[0], 100));

    store(database, &small(), &account(SEED_A), new, b"new", Some(old)).unwrap();

    assert_eq!(rows(database, "outbox.u.v1.").len(), 16);
}

#[test]
fn unsent_texts_do_not_count_in_the_acknowledgement_share() {
    let profile = Profile::new();
    let database = &profile.database;
    fill(database, &small(), SEED_A, 16);
    fill(database, &small(), SEED_B, 16);
    assert_eq!(rows(database, "outbox.u.v1.").len(), 32);
    let device = address(SEED_C, 1, key());
    // 32 unsent rows and 31 copies: above the share of 32, one below the total of 64.
    for low in 0..31 {
        enqueue(database, &small(), &device, &copy(id(1, low), NOW)).unwrap();
    }

    enqueue_admitted(
        database,
        &small(),
        &device,
        &copy(id(2, 0), NOW),
        Admission::Acknowledgement,
    )
    .unwrap();
}

/// Fills the outbox with unsent texts up to one bound, some of them of the account of [`SEED_A`].
type Bound = (&'static str, fn() -> OutboxSettings, fn(&Database));

const BOUNDS: [Bound; 3] = [
    ("the account", small, |database| {
        let refused = fill_until_refused(database, &small(), SEED_A);
        assert_eq!(refused, full(CapKind::Account));
    }),
    ("the total", small, |database| {
        for seed in [SEED_A, SEED_B] {
            let refused = fill_until_refused(database, &small(), seed);
            assert_eq!(refused, full(CapKind::Account));
        }
        let refused = fill_until_refused(database, &small(), SEED_C);
        assert_eq!(refused, full(CapKind::Total));
    }),
    ("the bytes", few_bytes, |database| {
        let half = usize::try_from(few_bytes().unsent_bytes()).unwrap();
        fill_bytes(database, SEED_A, half);
        assert_eq!(
            one_more(database, &few_bytes(), SEED_A),
            full(CapKind::Bytes)
        );
    }),
];

#[test]
fn unsent_texts_at_their_bound_leave_room() {
    for (what, settings, fill_to_bound) in BOUNDS {
        for devices in [1, 3] {
            let profile = Profile::new();
            let database = &profile.database;
            let settings = settings();
            let shared_key = key();
            let addresses: Vec<_> = (1..=devices)
                .map(|device| address(SEED_A, device, shared_key))
                .collect();
            for (device, address) in (0..).zip(&addresses) {
                awaiting_first(database, &settings, address, id(1, device), NOW, 0);
            }
            fill_to_bound(database);

            for (device, address) in (0..).zip(&addresses) {
                let acknowledgement = copy(id(2, device), NOW);
                enqueue_admitted(
                    database,
                    &settings,
                    address,
                    &acknowledgement,
                    Admission::Acknowledgement,
                )
                .unwrap();
                database
                    .transaction(|transaction| {
                        let again = reseal_copy(id(1, device), NOW, 0);
                        reseal_in(transaction, &settings, address, &again)
                    })
                    .unwrap();
                let kept = id(3, device);
                keep(database, &settings, address, pending_copy(kept, NOW, 1)).unwrap();
                let sealed = message_copy(kept, NOW, 1);
                enqueue_admitted(database, &settings, address, &sealed, Admission::Kept).unwrap();
                // The reply of an accept is a control copy.
                enqueue(database, &settings, address, &copy(id(4, device), NOW)).unwrap();
            }

            let queued = rows(database, "outbox.q.v1.").len();
            assert_eq!(
                queued,
                4 * usize::from(devices),
                "{what}, {devices} devices"
            );
            assert_eq!(rows(database, "outbox.t.v1."), [], "{what}");
        }
    }
}

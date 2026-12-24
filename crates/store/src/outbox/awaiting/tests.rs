// SPDX-License-Identifier: AGPL-3.0-only
//! The 76-byte layout of a copy awaiting its acknowledgement, byte by byte,
//! and the strict read of every malformed form.

use super::*;
use crate::outbox::{Route, SealedBlob};

const ID: [u8; 16] = [0x22; 16];

const WAIT: AckWait = AckWait {
    sent_at: 0x1112_1314_1516_1718,
    due_at: 0x2122_2324_2526_2728,
};

/// Where the base key of the state is.
const STATE_AT: usize = 1 + 16 + 1 + 1 + 8 + 8 + 8;

fn state() -> StateBaseKey {
    SealedBlob::for_tests(&[]).state
}

/// The record of a copy of [`ID`] sealed on [`state`].
fn record_of(id: MessageId, attempt: Attempt, route: u8, wait: AckWait) -> Option<AwaitingRecord> {
    let facts = AwaitingFacts::new(id, attempt, route, wait)?;
    Some(AwaitingRecord {
        facts,
        state: state(),
    })
}

fn first_by_put() -> AwaitingRecord {
    record_of(
        MessageId::from_bytes(ID),
        Attempt::First {
            history_index: 0x0102_0304_0506_0708,
        },
        ROUTE_MAILBOX,
        WAIT,
    )
    .unwrap()
}

#[test]
fn a_record_is_exactly_76_bytes_in_its_layout() {
    let mut expected = vec![2];
    expected.extend_from_slice(&ID);
    expected.extend_from_slice(&[0x01, 0x01]);
    expected.extend_from_slice(&[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]);
    expected.extend_from_slice(&[0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28]);
    expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    expected.extend_from_slice(&[0x05, 0x09]);
    expected.extend_from_slice(&[0; 31]);
    assert_eq!(expected.len(), 76);
    assert_eq!(LENGTH, 76);
    assert_eq!(first_by_put().encode(), expected);
}

#[test]
fn a_stored_record_reads_back_to_the_same_record() {
    let reseal_by_intro = record_of(
        MessageId::from_bytes(ID),
        Attempt::Reseal { history_index: 3 },
        ROUTE_INTRO,
        AckWait {
            sent_at: 9,
            due_at: 10,
        },
    )
    .unwrap();
    for record in [first_by_put(), reseal_by_intro] {
        assert_eq!(AwaitingRecord::decode(&record.encode()), Some(record));
    }
    assert!(reseal_by_intro.went_by_intro());
    assert!(!first_by_put().went_by_intro());
    assert_eq!(first_by_put().wait(), WAIT);
    assert_eq!(first_by_put().state(), state());
    assert_eq!(first_by_put().id(), &MessageId::from_bytes(ID));
    assert_eq!(
        first_by_put().attempt(),
        Attempt::First {
            history_index: 0x0102_0304_0506_0708
        }
    );
}

#[test]
fn a_control_copy_never_waits_for_an_acknowledgement() {
    assert_eq!(
        record_of(
            MessageId::from_bytes(ID),
            Attempt::Control,
            ROUTE_MAILBOX,
            WAIT,
        ),
        None
    );
}

/// A text copy of `attempt` whose text was written at `written_at`, over an intro route.
fn queued(attempt: Attempt, written_at: u64) -> QueuedCopy {
    QueuedCopy::new(
        MessageId::from_bytes(ID),
        written_at,
        Route::Intro { custodian: vec![1] },
        attempt,
        SealedBlob::for_tests(&[1]),
    )
    .unwrap()
}

#[test]
fn a_taken_copy_keeps_its_id_attempt_route_and_state_and_its_due_time_is_fixed_by_its_round() {
    const WRITTEN: u64 = 1_800_000_000;
    const RESEAL_WAIT: u64 = 72 * 3600;
    let settings = OutboxSettings::default();
    for (attempt, taken_at, due_at) in [
        (
            Attempt::First { history_index: 5 },
            WRITTEN + 10,
            WRITTEN + 10 + RESEAL_WAIT,
        ),
        (
            Attempt::Reseal { history_index: 5 },
            WRITTEN + 10,
            WRITTEN + 2 * RESEAL_WAIT,
        ),
        (
            Attempt::Reseal { history_index: 5 },
            WRITTEN + RESEAL_WAIT + 10,
            WRITTEN + 2 * RESEAL_WAIT + 10,
        ),
    ] {
        let record =
            AwaitingRecord::of_taken(&queued(attempt, WRITTEN), &settings, taken_at).unwrap();

        assert_eq!(
            record.wait(),
            AckWait {
                sent_at: taken_at,
                due_at
            },
            "{attempt:?}"
        );
        assert_eq!(record.id(), &MessageId::from_bytes(ID));
        assert_eq!(record.attempt(), attempt);
        assert!(record.went_by_intro());
        assert_eq!(record.state(), state());
    }
    assert_eq!(
        AwaitingRecord::of_taken(&queued(Attempt::Control, WRITTEN), &settings, WRITTEN),
        None
    );
}

#[test]
fn the_debug_output_of_a_record_holds_no_byte_of_the_state() {
    let shown = format!("{:?}", first_by_put());

    assert!(shown.contains("state: StateBaseKey(..)"), "{shown}");
    let pretty = format!("{:#?}", first_by_put());
    assert!(pretty.contains("state: StateBaseKey(..)"), "{pretty}");
}

#[test]
fn a_route_byte_that_is_no_route_is_refused() {
    for route in [0x00_u8, 0x03, 0xFF] {
        assert_eq!(
            record_of(
                MessageId::from_bytes(ID),
                Attempt::First { history_index: 0 },
                route,
                WAIT,
            ),
            None,
            "{route}"
        );
    }
}

#[test]
fn every_malformed_form_reads_as_no_record() {
    let good = first_by_put().encode();
    let mut forms: Vec<(&str, Vec<u8>)> = vec![("empty", Vec::new())];
    for format in [0_u8, 1, 3, 0xFF] {
        let mut bad = good.clone();
        bad[0] = format;
        forms.push(("another format byte", bad));
    }
    let mut long = good.clone();
    long.push(0);
    forms.push(("a trailing byte", long));
    forms.push(("a cut value", good[..LENGTH - 1].to_vec()));
    for attempt in [0x00_u8, 0x03, 0xFF] {
        let mut bad = good.clone();
        bad[17] = attempt;
        forms.push(("an attempt that does not wait", bad));
    }
    for route in [0x00_u8, 0x03] {
        let mut bad = good.clone();
        bad[18] = route;
        forms.push(("an unknown route", bad));
    }
    let mut first_format = vec![1];
    first_format.extend_from_slice(&good[1..27]);
    first_format.extend_from_slice(&good[35..43]);
    assert_eq!(first_format.len(), 35);
    forms.push(("the whole record of the format before", first_format));
    forms.push(("no state", good[..STATE_AT].to_vec()));
    for (what, value) in &forms {
        assert_eq!(AwaitingFacts::decode(value), None, "{what}");
        assert_eq!(AwaitingRecord::decode(value), None, "{what}");
    }
    // The bytes of the state are checked by the reads that return it only.
    forms.clear();
    let mut other_type = good.clone();
    other_type[STATE_AT] = 0x06;
    forms.push(("a state of another type byte", other_type));
    let mut second_encoding = good.clone();
    second_encoding[LENGTH - 1] |= 0x80;
    forms.push(("a second encoding of the same state", second_encoding));
    let mut zero_state = good.clone();
    zero_state[STATE_AT..].fill(0);
    forms.push(("a state of zero bytes", zero_state));
    for (what, value) in forms {
        assert_eq!(AwaitingRecord::decode(&value), None, "{what}");
        assert_eq!(
            AwaitingFacts::decode(&value),
            Some(first_by_put().facts),
            "{what}"
        );
    }
}

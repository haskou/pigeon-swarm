// SPDX-License-Identifier: AGPL-3.0-only
//! The layout of a finished record byte by byte and the closed set of its
//! reasons.

use super::*;
use pigeon_core::outbox::state::{CopyKind, Round};

const ID: MessageId = MessageId::from_bytes([0x22; 16]);

const STATES: [(DeliveryState, u8, u8); 15] = [
    (DeliveryState::Sent, 0x02, 0),
    (DeliveryState::Acknowledged, 0x05, 0),
    (DeliveryState::Failed(FailureReason::Expired), 0x03, 1),
    (DeliveryState::Failed(FailureReason::Unreachable), 0x03, 2),
    (
        DeliveryState::Failed(FailureReason::Unacknowledged),
        0x03,
        4,
    ),
    (DeliveryState::Failed(FailureReason::Unanswered), 0x03, 5),
    (DeliveryState::Dropped(DropReason::Revoked), 0x04, 1),
    (DeliveryState::Dropped(DropReason::AccountSealed), 0x04, 2),
    (DeliveryState::Dropped(DropReason::DeviceNotActive), 0x04, 3),
    (DeliveryState::Dropped(DropReason::ContactGone), 0x04, 4),
    (DeliveryState::Dropped(DropReason::HistoryGone), 0x04, 5),
    (
        DeliveryState::Dropped(DropReason::OwnDeviceRemovedUnsent),
        0x04,
        6,
    ),
    (
        DeliveryState::Dropped(DropReason::OwnDeviceRemovedQueued),
        0x04,
        7,
    ),
    (
        DeliveryState::Dropped(DropReason::NetworkEndedUnsent),
        0x04,
        8,
    ),
    (
        DeliveryState::Dropped(DropReason::NetworkEndedQueued),
        0x04,
        9,
    ),
];

#[test]
fn a_finished_record_is_27_bytes_in_format_one() {
    for (state, state_byte, reason_byte) in STATES {
        let value = TerminalRecord::new(ID, state, 0x0A0B_0C0D_0E0F_1011)
            .encode()
            .expect("terminal");
        let mut expected = vec![1];
        expected.extend_from_slice(ID.as_bytes());
        expected.extend_from_slice(&[state_byte, reason_byte]);
        expected.extend_from_slice(&[0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11]);
        assert_eq!(value, expected, "{state:?}");
        assert_eq!(value.len(), 27);
        let read = TerminalRecord::decode(&value).expect("reads");
        assert_eq!(
            (*read.id(), read.state(), read.finished_at()),
            (ID, state, 0x0A0B_0C0D_0E0F_1011)
        );
    }
}

#[test]
fn a_queued_or_awaiting_state_is_never_a_finished_record() {
    for state in [
        DeliveryState::Queued(CopyKind::Control),
        DeliveryState::Queued(CopyKind::Message(Round::First)),
        DeliveryState::Queued(CopyKind::Message(Round::Reseal)),
        DeliveryState::AwaitingAck(Round::First),
        DeliveryState::AwaitingAck(Round::Reseal),
    ] {
        assert_eq!(
            TerminalRecord::new(ID, state, 1).encode(),
            None,
            "{state:?}"
        );
    }
}

#[test]
fn every_value_that_is_not_exactly_a_record_reads_as_none() {
    let good = TerminalRecord::new(ID, DeliveryState::Sent, 7)
        .encode()
        .unwrap();
    let mut forms: Vec<(String, Vec<u8>)> = vec![
        ("empty".into(), Vec::new()),
        ("a cut record".into(), good[..26].to_vec()),
        ("a trailing byte".into(), [good.clone(), vec![0]].concat()),
    ];
    let mut format = good.clone();
    format[0] = 2;
    forms.push(("another format".into(), format));
    // The state byte 0x01 (queued) never appears in a finished record.
    for state in [0x00_u8, 0x01, 0x06, 0xFF] {
        let mut value = good.clone();
        value[17] = state;
        forms.push((format!("state {state:#04x}"), value));
    }
    // Every reason outside the closed set of its state.
    for (state, reasons) in [
        (0x02_u8, 1..=255_u8),
        (0x03, 6..=255),
        (0x04, 10..=255),
        (0x05, 1..=255),
    ] {
        for reason in reasons.step_by(37).chain([255]) {
            let mut value = good.clone();
            value[17] = state;
            value[18] = reason;
            forms.push((format!("state {state} reason {reason}"), value));
        }
    }
    // A failed or dropped record with no reason.
    for state in [0x03_u8, 0x04] {
        let mut value = good.clone();
        value[17] = state;
        value[18] = 0;
        forms.push((format!("state {state} without a reason"), value));
    }
    for (what, value) in forms {
        assert!(TerminalRecord::decode(&value).is_none(), "{what}");
    }
}

#[test]
fn the_pairs_just_outside_the_closed_sets_are_refused() {
    let read = |state: u8, reason: u8| {
        let mut value = vec![1];
        value.extend_from_slice(ID.as_bytes());
        value.extend_from_slice(&[state, reason]);
        value.extend_from_slice(&7_u64.to_be_bytes());
        TerminalRecord::decode(&value)
    };
    for (state, reason) in [
        (0x02, 1),
        (0x03, 0),
        (0x03, 6),
        (0x04, 0),
        (0x04, 10),
        (0x01, 0),
        (0x05, 1),
        (0x06, 0),
    ] {
        assert!(read(state, reason).is_none(), "{state:#04x} {reason}");
    }
    // The positive control: the pairs of the closed sets read.
    assert!(read(0x02, 0).is_some());
    assert!(read(0x03, 2).is_some());
    assert!(read(0x03, 4).is_some());
    assert!(read(0x03, 5).is_some());
    assert!(read(0x04, 4).is_some());
    assert!(read(0x04, 5).is_some());
    assert!(read(0x04, 6).is_some());
    assert!(read(0x04, 7).is_some());
    assert!(read(0x04, 8).is_some());
    assert!(read(0x04, 9).is_some());
    assert!(read(0x05, 0).is_some());
}

#[test]
fn the_retired_failure_reason_three_is_malformed_and_never_reused() {
    let mut value = vec![1];
    value.extend_from_slice(ID.as_bytes());
    value.extend_from_slice(&[0x03, 0x03]);
    value.extend_from_slice(&7_u64.to_be_bytes());
    assert!(TerminalRecord::decode(&value).is_none());
}

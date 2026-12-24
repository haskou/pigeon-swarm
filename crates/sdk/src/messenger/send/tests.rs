// SPDX-License-Identifier: AGPL-3.0-only
//! What a send content is made of: each variant holds exactly what its copies
//! need, so the pairs the old shape allowed (a text with no send row, a
//! grant-only message with a row or a re-seal) are not values of the type.

pub(super) mod kept_rows;

use std::time::{Duration, UNIX_EPOCH};

use pigeon_core::outbox::{MessageId as CoreMessageId, state::Admission};
use pigeon_crypto::{device::DeviceId, mothers};
use pigeon_platform::clock::FixedClock;
use pigeon_proto::identity_records::NetworkId;

use super::{Content, Target};
use crate::{
    error::SdkError,
    messenger::timestamp_ms,
    profile::{ContentKind, SentRow},
};

const TEXT: &[u8] = b"hello";
const ROW_TIME_MS: u64 = 1_800_000_123_456;

fn network() -> NetworkId {
    NetworkId::new(vec![1]).unwrap()
}

/// The admission of a target that carries `content`, for a made-up peer.
fn admission_of(content: Content<'_>) -> Admission {
    let peer = *mothers::account_keys_b().unwrap().account_id();
    let network = network();
    Target {
        peer: &peer,
        device_id: DeviceId::new(1).unwrap(),
        network: &network,
        content,
    }
    .admission()
}

fn reseal() -> Content<'static> {
    Content::Reseal {
        text: TEXT,
        id: CoreMessageId::from_bytes([7; 16]),
        history_index: 3,
        sent_ms: ROW_TIME_MS,
        silent: None,
    }
}

#[test]
fn a_text_always_carries_the_time_of_its_send_row() {
    let content = Content::Text {
        text: TEXT,
        row: SentRow::at(ROW_TIME_MS),
    };

    assert_eq!(content.text_sent(), Some((TEXT, ROW_TIME_MS)));
}

#[test]
fn a_grant_only_message_has_no_text_and_no_time() {
    assert_eq!(Content::GrantOnly.text_sent(), None);
}

#[test]
fn a_re_seal_carries_the_text_and_the_time_of_the_row_it_reads() {
    assert_eq!(reseal().text_sent(), Some((TEXT, ROW_TIME_MS)));
}

#[test]
fn a_text_and_its_re_seal_are_the_text_kind_and_a_grant_only_message_is_not() {
    let text = Content::Text {
        text: TEXT,
        row: SentRow::at(ROW_TIME_MS),
    };

    assert!(matches!(text.kind(), ContentKind::Text));
    assert!(matches!(reseal().kind(), ContentKind::Text));
    assert!(matches!(Content::GrantOnly.kind(), ContentKind::GrantOnly));
}

#[test]
fn each_content_is_queued_under_its_own_admission() {
    let text = Content::Text {
        text: TEXT,
        row: SentRow::at(ROW_TIME_MS),
    };

    assert_eq!(admission_of(text), Admission::Message);
    assert_eq!(admission_of(Content::GrantOnly), Admission::Control);
    assert_eq!(admission_of(reseal()), Admission::Continuation);
}

/// The first whole second whose millisecond count is above `u64::MAX`. The system time holds it on
/// Linux and macOS; Windows ends sooner.
const SECONDS_BEYOND_U64_MILLISECONDS: u64 = u64::MAX / 1_000 + 1;

#[test]
fn the_time_of_a_write_proof_is_the_clock_in_milliseconds() {
    let clock = FixedClock::at(UNIX_EPOCH + Duration::from_millis(1_800_000_000_999));
    assert_eq!(timestamp_ms(&clock).unwrap(), 1_800_000_000_999);
}

#[test]
fn a_clock_far_beyond_u64_milliseconds_reads_as_the_largest_time() {
    let instant = UNIX_EPOCH
        .checked_add(Duration::from_secs(SECONDS_BEYOND_U64_MILLISECONDS))
        .expect("the system time holds the instant");
    assert_eq!(timestamp_ms(&FixedClock::at(instant)).unwrap(), u64::MAX);
}

#[test]
fn a_clock_before_1970_gives_no_time_for_a_write_proof() {
    let before = FixedClock::at(UNIX_EPOCH - Duration::from_secs(1));
    assert!(matches!(
        timestamp_ms(&before),
        Err(SdkError::ClockUnusable)
    ));
}

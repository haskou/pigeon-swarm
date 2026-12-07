// SPDX-License-Identifier: AGPL-3.0-only
//! What a send content is made of: each variant holds exactly what its copies
//! need, so the pairs the old shape allowed (a text with no send row, a
//! grant-only message with a row or a re-seal) are not values of the type.

use pigeon_core::outbox::{MessageId as CoreMessageId, state::Admission};
use pigeon_crypto::{device::DeviceId, mothers};
use pigeon_proto::identity_records::NetworkId;

use super::{Content, Target};
use crate::profile::{ContentKind, SentRow};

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

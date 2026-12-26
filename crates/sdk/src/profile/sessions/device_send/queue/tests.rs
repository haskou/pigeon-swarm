// SPDX-License-Identifier: AGPL-3.0-only
//! The fallback of the retry jitter: the longest wait, never a number out of the range, the
//! history row a send shares between its copies, and the read of the finished copies that the
//! outbox tests use.

use std::{num::NonZeroU64, sync::Arc};

use pigeon_core::outbox::{MessageId, state::DeliveryState};
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_store::outbox;

use super::{
    copy::{CopyRoute, QueueCopy, SentRow},
    longest_draw,
};
use crate::{error::SdkError, profile::Profile};

impl Profile {
    /// The state of every finished copy of the device at `address`, in name order, read from the
    /// names of the finished records, so a test sees the copies a send ended without keeping
    /// their ids.
    pub(crate) fn finished_states_for_test(
        &self,
        address: &SessionRecordAddress,
    ) -> Result<Vec<DeliveryState>, SdkError> {
        let prefix = format!("outbox.t.v1.{}.", address.as_str());
        let mut states = Vec::new();
        for name in self.database.names_with_prefix(&prefix)? {
            let hex = name.strip_prefix(&prefix).unwrap_or_default();
            let mut bytes = [0_u8; 16];
            for (byte, pair) in bytes.iter_mut().zip(hex.as_bytes().chunks(2)) {
                *byte = std::str::from_utf8(pair)
                    .ok()
                    .and_then(|digits| u8::from_str_radix(digits, 16).ok())
                    .unwrap_or_default();
            }
            let id = MessageId::from_bytes(bytes);
            states.extend(outbox::delivery_state(&self.database, address, &id)?);
        }
        Ok(states)
    }
}

#[test]
fn the_fallback_draw_is_the_largest_number_below_the_bound() {
    for (bound, largest) in [(1, 0), (2, 1), (10, 9), (u64::MAX, u64::MAX - 1)] {
        assert_eq!(longest_draw(NonZeroU64::new(bound).unwrap()), largest);
    }
}

#[test]
fn the_row_of_a_send_keeps_the_index_the_first_copy_wrote() {
    let row = SentRow::at(5_000);
    assert_eq!(row.index(), None, "not written yet");

    row.written(7);
    row.written(9);

    assert_eq!(row.index(), Some(7), "a later copy changes nothing");
    assert_eq!((row.time_ms(), row.enqueued_at()), (5_000, 5));
}

#[test]
fn a_new_seal_is_queued_at_the_whole_seconds_of_its_row_time() {
    let route = CopyRoute::Intro {
        network: b"public".to_vec(),
        custodian: vec![1],
    };
    let reseal = QueueCopy::resealed(
        MessageId::from_bytes([7; 16]),
        route.clone(),
        3,
        7_999,
        None,
    );
    let first = QueueCopy::of_text(route, SentRow::at(5_999));

    assert_eq!(reseal.queued_at(1_000_000), 7);
    assert_eq!(first.queued_at(1_000_000), 5);
}

#[test]
fn the_commit_of_a_copy_of_a_text_hands_its_row_index_to_the_copies_that_follow() {
    let row = SentRow::at(5_000);
    let first = QueueCopy::of_text(
        CopyRoute::Intro {
            network: b"public".to_vec(),
            custodian: vec![1],
        },
        Arc::clone(&row),
    );
    let control = QueueCopy::fresh(CopyRoute::Intro {
        network: b"public".to_vec(),
        custodian: vec![1],
    });

    control.row_written(4);
    assert_eq!(row.index(), None, "a control copy has no row");
    first.row_written(3);

    assert_eq!(row.index(), Some(3));
}

// SPDX-License-Identifier: AGPL-3.0-only
//! The fallback of the retry jitter: the longest wait, never a number out of the range, and the
//! read of the finished copies that the outbox tests use.

use std::num::NonZeroU64;

use pigeon_core::outbox::{MessageId, state::DeliveryState};
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_store::outbox;

use super::longest_draw;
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

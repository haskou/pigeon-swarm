// SPDX-License-Identifier: AGPL-3.0-only
//! The rows that the cost measurements of the message requests plant because a run would take too
//! many messages to make them: sessions at the bound of one request, and finished copies.

use pigeon_core::{message_requests::SESSION_BYTES_BOUND, outbox::state::DropReason};
use pigeon_crypto::{device_auth::DeviceAuthPublicKey, session::record::SessionRecordKeyPrefix};
use pigeon_proto::identity_records::MAX_DEVICE_ID;
use pigeon_store::outbox;

use super::*;
use crate::profile::{CopyRoute, QueueCopy};

/// The copies queued at a time, within what one device may have queued.
const BATCH: usize = 256;

impl Profile {
    /// Plants one session row of `account` for each device id, under the key that `key_of` gives
    /// that id: the bytes of the rows are the most that one request may hold.
    pub(crate) fn plant_sessions_at_their_bound_for_a_test(
        &self,
        account: &AccountId,
        key_of: impl Fn(u8) -> DeviceAuthPublicKey,
    ) {
        let bound = usize::try_from(SESSION_BYTES_BOUND).unwrap();
        let value = vec![2; bound / usize::from(MAX_DEVICE_ID)];
        for id in 1..=MAX_DEVICE_ID {
            let prefix = SessionRecordKeyPrefix::of(account, &key_of(id));
            let name = format!("session.v1.{}{id}", prefix.as_str());
            sessions::plant_row_for_a_test(&self.database, &name, &value).unwrap();
        }
    }

    /// Leaves `count` finished records: control copies queued for `device` and then dropped.
    pub(crate) fn finish_copies_for_a_test(&self, device: &RemoteDevice, count: usize) {
        let now = self.outbox_now().unwrap();
        let settings = self.outbox_settings();
        let mut left = count;
        while left > 0 {
            let batch = left.min(BATCH);
            for _ in 0..batch {
                let copy = QueueCopy::fresh(CopyRoute::Mailbox {
                    network: b"public".to_vec(),
                });
                self.queue_copy_for_tests(device, &copy, &[9; 64], now)
                    .unwrap();
            }
            self.database
                .transaction(|transaction| {
                    outbox::drop_keys_in(
                        transaction,
                        &settings,
                        device.account_id(),
                        &[*device.key()],
                        DropReason::Revoked,
                        now,
                    )
                })
                .unwrap();
            left -= batch;
        }
        let finished = self.database.names_with_prefix("outbox.t.v1.").unwrap();
        assert_eq!(finished.len(), count);
    }
}

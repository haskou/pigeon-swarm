// SPDX-License-Identifier: AGPL-3.0-only
// PS-864 (SL-HOLD863, SL-ACCEPT864 A1): `WriteGrant::new` takes an own key only, and the
// received grant takes a received key only and never raw bytes. It takes that key by
// value (PS-707): a borrowed key, which the grant would have to copy, is refused, so no
// caller can build a received grant beside a second holder of the same key.
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_crypto::received_write_key::ReceivedWriteKey;
use pigeon_crypto::write_grant::{ReceivedWriteGrant, WriteGrant};
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_id::MailboxId;

fn main() {
    fn own_grant_of_a_received_key(
        network: NetworkId,
        mailbox: MailboxId,
        key: &ReceivedWriteKey,
    ) -> WriteGrant {
        WriteGrant::new(network, mailbox, key, 1)
    }
    fn received_grant_of_an_own_key(
        network: NetworkId,
        mailbox: MailboxId,
        key: MailboxWriteKey,
    ) -> ReceivedWriteGrant {
        ReceivedWriteGrant::new(network, mailbox, key, 1)
    }
    fn received_grant_of_raw_bytes(network: NetworkId, mailbox: MailboxId) -> ReceivedWriteGrant {
        ReceivedWriteGrant::new(network, mailbox, [7_u8; 32], 1)
    }
    fn received_grant_of_a_borrowed_key(
        network: NetworkId,
        mailbox: MailboxId,
        key: &ReceivedWriteKey,
    ) -> ReceivedWriteGrant {
        ReceivedWriteGrant::new(network, mailbox, key, 1)
    }
    let _ = (
        own_grant_of_a_received_key,
        received_grant_of_an_own_key,
        received_grant_of_raw_bytes,
        received_grant_of_a_borrowed_key,
    );
}

// SPDX-License-Identifier: AGPL-3.0-only
// PS-864 (SL-HOLD863): the two sealed kinds are two types, so a stored received key cannot
// be handed to the opener of an own key, nor the other way round. The labels hold the same
// separation at run time (`mailbox_key_wrap::tests`).
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::mailbox_key_wrap::{WrappedMailboxWriteKey, received::WrappedReceivedWriteKey};
use pigeon_crypto::mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey};
use pigeon_crypto::received_write_key::ReceivedWriteKey;
use pigeon_proto::mailbox_id::MailboxId;

fn main() {
    fn received_record_as_own(
        root_key: &RootKey,
        wrapped: &WrappedReceivedWriteKey,
        mailbox_id: &MailboxId,
        public_key: &MailboxWritePublicKey,
    ) {
        let _ = MailboxWriteKey::open_sealed(root_key, wrapped, mailbox_id, public_key);
    }
    fn own_record_as_received(
        root_key: &RootKey,
        wrapped: &WrappedMailboxWriteKey,
        mailbox_id: &MailboxId,
        public_key: &MailboxWritePublicKey,
    ) {
        let _ = ReceivedWriteKey::open_sealed(root_key, wrapped, mailbox_id, public_key);
    }
    let _ = (received_record_as_own, own_record_as_received);
}

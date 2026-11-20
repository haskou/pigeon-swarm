// SPDX-License-Identifier: AGPL-3.0-only
// PS-864 (SL-HOLD863, the `write_key().wrap` route): a parsed key seals only as its own
// kind. `ReceivedWriteKey::wrap` exists, so the result type is what is refused, in the
// method form and in the form that names the own-key sealer.
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::mailbox_key_wrap::WrappedMailboxWriteKey;
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_crypto::write_grant::WriteGrant;
use pigeon_proto::mailbox_id::MailboxId;

fn main() {
    fn method_form(bytes: &[u8], root_key: &RootKey, mailbox_id: &MailboxId) {
        let grant = WriteGrant::parse(bytes).unwrap();
        let _: WrappedMailboxWriteKey = grant.write_key().wrap(root_key, mailbox_id).unwrap();
    }
    fn named_form(bytes: &[u8], root_key: &RootKey, mailbox_id: &MailboxId) {
        let grant = WriteGrant::parse(bytes).unwrap();
        let _ = MailboxWriteKey::wrap(grant.write_key(), root_key, mailbox_id);
    }
    let _ = (method_form, named_form);
}

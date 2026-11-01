// SPDX-License-Identifier: AGPL-3.0-only
// PS-864 (SL-ACCEPT864 A2): `sealed` stops an impl, not a call. The signer method takes a
// message only `MailboxWriteProof::sign` builds, so a caller outside the crate has no
// `XEdDSA` oracle under the write key over bytes of its choice, past the
// `pigeon.mailbox-put.v1` domain: not through a generic, not through `dyn`, not on a
// concrete key.
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_crypto::mailbox_write_proof::PutSigner;
use pigeon_crypto::received_write_key::ReceivedWriteKey;

fn main() {
    fn generic<Key: PutSigner>(key: &Key, chosen: &[u8; 93]) {
        let _ = key.sign_put(chosen);
    }
    fn dynamic(key: &dyn PutSigner, chosen: &[u8; 93]) {
        let _ = key.sign_put(chosen);
    }
    fn on_a_received_key(key: &ReceivedWriteKey, chosen: &[u8; 93]) {
        let _ = key.sign_put(chosen);
        let _ = key.sign(chosen);
    }
    fn on_an_own_key(key: &MailboxWriteKey, chosen: &[u8; 93]) {
        let _ = key.sign_put(chosen);
        let _ = key.sign(chosen);
    }
    let _ = (
        generic::<MailboxWriteKey>,
        dynamic,
        on_a_received_key,
        on_an_own_key,
    );
}

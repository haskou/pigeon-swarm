// SPDX-License-Identifier: AGPL-3.0-only
// ADR 0011 2.6 (plaintext release rule): before `bind` the plaintext is only
// lent; the owned buffer, the session and the message cannot be read out, and
// the unbound value never encrypts or decrypts.
use pigeon_crypto::session::first_message::UnboundFirstMessage;

fn main() {
    fn leak(mut message: UnboundFirstMessage<'_>) {
        let _ = &message.plaintext;
        let _ = &message.opened;
        let _ = message.encrypt(b"x");
        let _ = message.decrypt(b"x");
    }
    let _ = leak;
}

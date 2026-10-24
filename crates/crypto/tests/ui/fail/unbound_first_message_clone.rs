// SPDX-License-Identifier: AGPL-3.0-only
// ADR 0011 2.6: an unbound first message is bound or dropped, never copied.
use pigeon_crypto::session::first_message::UnboundFirstMessage;

fn assert_clone<T: Clone>() {}

fn main() {
    assert_clone::<UnboundFirstMessage<'static>>();
    fn duplicate(message: UnboundFirstMessage<'_>) {
        let _ = message.clone();
    }
    let _ = duplicate;
}

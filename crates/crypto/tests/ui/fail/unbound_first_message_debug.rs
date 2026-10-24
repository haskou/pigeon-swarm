// SPDX-License-Identifier: AGPL-3.0-only
// ADR 0011 2.6: the unbound first message holds a plaintext and a session; no `Debug`.
use pigeon_crypto::session::first_message::UnboundFirstMessage;

fn main() {
    fn print(message: &UnboundFirstMessage<'_>) -> String {
        format!("{message:?}")
    }
    let _ = print;
}

// SPDX-License-Identifier: AGPL-3.0-only
// The result of a bind holds the owned plaintext and a session; no `Debug`.
use pigeon_crypto::session::first_message::BoundFirstMessage;

fn main() {
    fn print(bound: &BoundFirstMessage) -> String {
        format!("{bound:?}")
    }
    let _ = print;
}
